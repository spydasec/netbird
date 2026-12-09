package notifications

import (
	"context"
	"slices"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
)

const (
	disconnectGrace = 5 * time.Minute
	monitorInterval = time.Minute
	monitorWarmup   = 2 * time.Minute
)

type disconnectMonitor struct {
	store     store.Store
	channels  *channelStore
	dispatch  *dispatcher
	listPeers func(ctx context.Context, accountID string) ([]*nbpeer.Peer, error)
	now       func() time.Time

	alerted   map[string]struct{}
	baselined bool
}

func newDisconnectMonitor(st store.Store, channels *channelStore, d *dispatcher) *disconnectMonitor {
	return &disconnectMonitor{
		store:    st,
		channels: channels,
		dispatch: d,
		listPeers: func(ctx context.Context, accountID string) ([]*nbpeer.Peer, error) {
			return st.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
		},
		now:     time.Now,
		alerted: make(map[string]struct{}),
	}
}

func (w *disconnectMonitor) run(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	// Peers reconnect after a management restart; scanning at once would see them all offline.
	timer := time.NewTimer(monitorWarmup)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			w.scan(ctx)
			timer.Reset(monitorInterval)
		}
	}
}

func (w *disconnectMonitor) scan(ctx context.Context) {
	accounts, err := w.channels.accountsSubscribedTo(ctx, EventRoutingPeerDisconnect)
	if err != nil {
		log.Warnf("notifications: routing peer monitor: %v", err)
		return
	}
	stillRouting := make(map[string]struct{})
	for _, accountID := range accounts {
		peers, err := w.routingPeers(ctx, accountID)
		if err != nil {
			log.Warnf("notifications: routing peers of account %s: %v", accountID, err)
			continue
		}
		for _, p := range peers {
			stillRouting[p.ID] = struct{}{}
			w.check(accountID, p)
		}
	}
	for id := range w.alerted {
		if _, ok := stillRouting[id]; !ok {
			delete(w.alerted, id)
		}
	}
	w.baselined = true
}

func (w *disconnectMonitor) check(accountID string, p *nbpeer.Peer) {
	if p.Status == nil || p.Status.Connected {
		delete(w.alerted, p.ID)
		return
	}
	if p.Status.LastSeen.IsZero() || w.now().Sub(p.Status.LastSeen) < disconnectGrace {
		return
	}
	if _, done := w.alerted[p.ID]; done {
		return
	}
	w.alerted[p.ID] = struct{}{}
	if !w.baselined {
		return
	}
	w.dispatch.notifyDirect(&activity.Event{
		Timestamp: w.now().UTC(),
		AccountID: accountID,
		TargetID:  p.ID,
		Meta: map[string]any{
			"name": p.Name, "ip": p.IP.String(), "hostname": p.Meta.Hostname,
			"last_seen": p.Status.LastSeen.UTC().Format(time.RFC3339),
		},
	}, EventRoutingPeerDisconnect)
}

func (w *disconnectMonitor) routingPeers(ctx context.Context, accountID string) ([]*nbpeer.Peer, error) {
	routes, err := w.store.GetAccountRoutes(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, err
	}
	routers, err := w.store.GetNetworkRoutersByAccountID(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, err
	}
	var peerIDs, groupIDs []string
	for _, r := range routes {
		if r.Enabled {
			peerIDs, groupIDs = append(peerIDs, r.Peer), append(groupIDs, r.PeerGroups...)
		}
	}
	for _, r := range routers {
		if r.Enabled {
			peerIDs, groupIDs = append(peerIDs, r.Peer), append(groupIDs, r.PeerGroups...)
		}
	}
	if len(groupIDs) > 0 {
		groups, err := w.store.GetAccountGroups(ctx, store.LockingStrengthNone, accountID)
		if err != nil {
			return nil, err
		}
		for _, g := range groups {
			if slices.Contains(groupIDs, g.ID) {
				peerIDs = append(peerIDs, g.Peers...)
			}
		}
	}
	if len(peerIDs) == 0 {
		return nil, nil
	}

	peers, err := w.listPeers(ctx, accountID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(peers, func(p *nbpeer.Peer) bool { return !slices.Contains(peerIDs, p.ID) }), nil
}
