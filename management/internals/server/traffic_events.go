package server

import (
	"context"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/trafficevents"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
)

type lazyPeerGroups struct {
	s *BaseServer
}

func (l lazyPeerGroups) GetPeerGroupIDs(ctx context.Context, accountID, peerID string) ([]string, error) {
	return l.s.GroupsManager().GetPeerGroupIDs(ctx, accountID, peerID)
}

// TrafficEvents returns the traffic events module, created once.
func (s *BaseServer) TrafficEvents() *trafficevents.Module {
	return Create(s, func() *trafficevents.Module {
		m, err := trafficevents.New(
			trafficevents.Config{URL: s.Config.TrafficEvents.URL, StoreEncryptionKey: s.Config.DataStoreEncryptionKey},
			s.Store(), s.EventStore(), lazyPeerGroups{s: s}, s.PermissionsManager(),
		)
		if err != nil {
			log.Fatalf("failed to create traffic events module: %v", err)
		}
		nbgrpc.SetFlowConfigProvider(m.Flow)
		m.Settings.OnChange(func(accountID string) { go s.pushNetbirdConfig(accountID) })
		m.Start(context.Background())
		return m
	})
}

type netbirdConfigPusher interface {
	PushNetbirdConfig(ctx context.Context, accountID string, peer *nbpeer.Peer)
}

// pushNetbirdConfig sends the account's connected peers their current NetbirdConfig, which
// carries per-account settings. Network map updates carry no NetbirdConfig, so they would not.
func (s *BaseServer) pushNetbirdConfigToPeer(accountID, peerID string) {
	pusher, ok := s.SecretsManager().(netbirdConfigPusher)
	if !ok {
		return
	}
	ctx := context.Background()
	p, err := s.Store().GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		log.Debugf("failed to load peer %s to push a new config: %v", peerID, err)
		return
	}
	pusher.PushNetbirdConfig(ctx, accountID, p)
}

func (s *BaseServer) pushNetbirdConfig(accountID string) {
	pusher, ok := s.SecretsManager().(netbirdConfigPusher)
	if !ok {
		return
	}
	ctx := context.Background()
	peers, err := s.Store().GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	if err != nil {
		log.Warnf("traffic events: failed to load peers to push the new config: %v", err)
		return
	}
	for _, p := range peers {
		pusher.PushNetbirdConfig(ctx, accountID, p)
	}
}
