package trafficevents

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
)

const (
	reauthorizeInterval = 30 * time.Second
	maxEventsPerSecond  = 200
	eventBurst          = 2000
)

type peerGroupsReader interface {
	GetPeerGroupIDs(ctx context.Context, accountID, peerID string) ([]string, error)
}

type receiver struct {
	flowproto.UnimplementedFlowServiceServer

	store    store.Store
	settings *SettingsManager
	groups   peerGroupsReader
	signer   *tokenSigner
	enricher *enricher
	events   *eventStore

	reauthorizeEvery time.Duration

	mu      sync.Mutex
	streams map[string]*activeStream
}

type activeStream struct {
	cancel context.CancelFunc
}

func (r *receiver) Events(stream flowproto.FlowService_EventsServer) error {
	peer, err := r.authenticate(stream.Context())
	if err != nil {
		return err
	}

	ctx, release := r.claimStream(stream.Context(), peer.ID)
	defer release()

	// Clients wait for this, which also carries the response headers, before sending events.
	if err := stream.Send(&flowproto.FlowEventAck{IsInitiator: true}); err != nil {
		return err
	}

	events := receiveEvents(ctx, stream)
	limiter := newRateLimiter(maxEventsPerSecond, eventBurst)
	authorizedAt := time.Now()
	for {
		var ev *flowproto.FlowEvent
		select {
		case <-ctx.Done():
			return status.Error(codes.Canceled, "stream closed")
		case in := <-events:
			if errors.Is(in.err, io.EOF) {
				return nil
			}
			if in.err != nil {
				return in.err
			}
			ev = in.event
		}
		if ev.GetIsInitiator() && len(ev.GetEventId()) == 0 {
			continue
		}
		if err := limiter.wait(ctx); err != nil {
			return err
		}

		if time.Since(authorizedAt) > r.reauthorizeEvery {
			if peer, err = r.authorize(ctx, peer.AccountID, peer.ID); err != nil {
				return err
			}
			authorizedAt = time.Now()
		}

		if base64.StdEncoding.EncodeToString(ev.GetPublicKey()) != peer.Key {
			return status.Error(codes.PermissionDenied, "event public key does not match the token's peer")
		}
		if err := r.saveEvent(ctx, peer, ev); err != nil {
			return err
		}
		if err := stream.Send(&flowproto.FlowEventAck{EventId: ev.GetEventId(), IsInitiator: ev.GetIsInitiator()}); err != nil {
			return err
		}
	}
}

func (r *receiver) saveEvent(ctx context.Context, peer *nbpeer.Peer, ev *flowproto.FlowEvent) error {
	snap, err := r.enricher.snapshot(ctx, peer.AccountID)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to load account data for traffic events: %v", err)
		return status.Error(codes.Unavailable, "load account data")
	}
	rec, err := r.enricher.record(snap, peer, ev)
	if err != nil {
		log.WithContext(ctx).Debugf("dropping traffic event from peer %s: %v", peer.ID, err)
		return nil
	}
	if err := r.events.save(ctx, uuid.UUID(ev.GetEventId()).String(), rec); err != nil {
		log.WithContext(ctx).Errorf("failed to store traffic event from peer %s: %v", peer.ID, err)
		return status.Error(codes.Unavailable, "store traffic event")
	}
	return nil
}

func (r *receiver) claimStream(parent context.Context, peerID string) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	own := &activeStream{cancel: cancel}
	r.mu.Lock()
	if r.streams == nil {
		r.streams = make(map[string]*activeStream)
	}
	if previous, ok := r.streams[peerID]; ok {
		previous.cancel()
	}
	r.streams[peerID] = own
	r.mu.Unlock()

	return ctx, func() {
		cancel()
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.streams[peerID] == own {
			delete(r.streams, peerID)
		}
	}
}

func (r *receiver) authenticate(ctx context.Context) (*nbpeer.Peer, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get("authorization")
	if len(values) != 1 {
		return nil, status.Error(codes.Unauthenticated, "missing traffic events token")
	}
	claims, err := r.signer.verify(values[0])
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	accountID, err := r.store.GetAccountIDByPeerID(ctx, store.LockingStrengthNone, claims.PeerID)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "unknown peer")
	}
	return r.authorize(ctx, accountID, claims.PeerID)
}

func (r *receiver) authorize(ctx context.Context, accountID, peerID string) (*nbpeer.Peer, error) {
	peer, err := r.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "unknown peer")
	}
	if peer.Status != nil && (peer.Status.RequiresApproval || peer.Status.LoginExpired) {
		return nil, status.Error(codes.PermissionDenied, "peer is pending approval or its login expired")
	}
	if peer.UserID != "" {
		user, err := r.store.GetUserByUserID(ctx, store.LockingStrengthNone, peer.UserID)
		if err != nil {
			return nil, status.Error(codes.PermissionDenied, "unknown peer owner")
		}
		if user.Blocked || user.PendingApproval {
			return nil, status.Error(codes.PermissionDenied, "peer owner is blocked or pending approval")
		}
	}

	extra, err := r.settings.GetExtraSettings(ctx, accountID)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "load traffic events settings")
	}
	groups, err := r.groups.GetPeerGroupIDs(ctx, accountID, peer.ID)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "load peer groups")
	}
	if !loggingEnabledFor(extra, groups) {
		return nil, status.Error(codes.PermissionDenied, "traffic events are not enabled for this peer")
	}
	return peer, nil
}

type received struct {
	event *flowproto.FlowEvent
	err   error
}

func receiveEvents(ctx context.Context, stream flowproto.FlowService_EventsServer) <-chan received {
	out := make(chan received)
	go func() {
		for {
			ev, err := stream.Recv()
			select {
			case out <- received{event: ev, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return out
}
