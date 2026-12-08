package sshrecording

import (
	"context"
	"errors"
	"fmt"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/metadata"

	"github.com/netbirdio/netbird/management/internals/modules/peertoken"
	recordergrpc "github.com/netbirdio/netbird/management/internals/modules/sshrecording/grpc"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	mgmproto "github.com/netbirdio/netbird/shared/management/proto"
)

var _ recordergrpc.Authenticator = (*tokenAuthenticator)(nil)

type tokenAuthenticator struct {
	m *Module
}

func (m *Module) Config(peerID string, peerGroups []string) *mgmproto.SSHRecordingConfig {
	ctx := context.Background()
	accountID, err := m.store.GetAccountIDByPeerID(ctx, store.LockingStrengthNone, peerID)
	if err != nil {
		log.Debugf("SSH recording: account of peer %s not found: %v", peerID, err)
		return nil
	}
	s, err := m.Settings.Load(ctx, accountID)
	if err != nil {
		log.Warnf("SSH recording: %v", err)
		return nil
	}
	if !s.AllowsAny(peerGroups) {
		return &mgmproto.SSHRecordingConfig{}
	}

	cfg := &mgmproto.SSHRecordingConfig{Required: true}
	if m.url == "" {
		return cfg
	}
	payload, signature, err := m.signer.Issue(peerID)
	if err != nil {
		log.Errorf("SSH recording: issue token for peer %s: %v", peerID, err)
		return cfg
	}
	cfg.Url, cfg.TokenPayload, cfg.TokenSignature = m.url, payload, signature
	return cfg
}

func (a *tokenAuthenticator) Authenticate(ctx context.Context, claimedPeerID string) (recordergrpc.Identity, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get("authorization")
	if len(values) != 1 {
		return recordergrpc.Identity{}, errors.New("missing recording token")
	}
	claims, err := a.m.signer.Verify(values[0])
	if err != nil {
		return recordergrpc.Identity{}, err
	}
	if claimedPeerID != claims.PeerID {
		return recordergrpc.Identity{}, fmt.Errorf("claimed peer %q does not match the token's peer", claimedPeerID)
	}

	accountID, err := a.m.store.GetAccountIDByPeerID(ctx, store.LockingStrengthNone, claims.PeerID)
	if err != nil {
		return recordergrpc.Identity{}, fmt.Errorf("%w: unknown peer", peertoken.ErrPeerNotAllowed)
	}
	peer, err := peertoken.ActivePeer(ctx, a.m.store, accountID, claims.PeerID)
	if err != nil {
		return recordergrpc.Identity{}, err
	}
	if err := a.requireRecording(ctx, accountID, peer); err != nil {
		return recordergrpc.Identity{}, err
	}
	return recordergrpc.Identity{AccountID: accountID, PeerID: peer.ID, Name: peer.Name, IP: peer.IP.String()}, nil
}

func (a *tokenAuthenticator) requireRecording(ctx context.Context, accountID string, peer *nbpeer.Peer) error {
	s, err := a.m.Settings.Load(ctx, accountID)
	if err != nil {
		return err
	}
	groups, err := a.m.groups.GetPeerGroupIDs(ctx, accountID, peer.ID)
	if err != nil {
		return err
	}
	if !s.AllowsAny(groups) {
		return fmt.Errorf("%w: SSH recording is not required for this peer", peertoken.ErrPeerNotAllowed)
	}
	return nil
}
