package server

import (
	"context"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/birddrop"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server"
)

type groupsDeletedNotifier interface {
	OnGroupsDeleted(fn func(ctx context.Context, accountID string, groupIDs []string))
}

type groupDeleteGuarded interface {
	OnGroupDelete(guard server.GroupDeleteGuard)
}

func (s *BaseServer) BirdDropManager() *birddrop.Manager {
	return Create(s, func() *birddrop.Manager {
		am := s.AccountManager()
		syncer, ok := am.(birddrop.PolicySyncer)
		if !ok {
			log.Fatalf("account manager %T cannot maintain the BirdDrop policy", am)
		}
		m, err := birddrop.NewManager(s.Store(), s.EventStore(), s.PermissionsManager(), syncer)
		if err != nil {
			log.Fatalf("failed to create BirdDrop manager: %v", err)
		}
		if notifier, ok := am.(groupsDeletedNotifier); ok {
			notifier.OnGroupsDeleted(m.GroupsDeleted)
		}
		m.OnChange(func(accountID string) { go s.pushNetbirdConfig(accountID) })
		m.OnStaleDecision(s.pushNetbirdConfigToPeer)
		nbgrpc.SetBirdDropConfigProvider(m)
		go m.ReapplyAll(context.Background())
		return m
	})
}
