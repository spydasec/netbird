package server

import (
	"context"
	"errors"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
)

func (s *BaseServer) Notifications() *notifications.Module {
	return Create(s, func() *notifications.Module {
		m, err := notifications.New(
			notifications.Config{StoreEncryptionKey: s.Config.DataStoreEncryptionKey, SMTP: s.Config.Notifications.SMTP},
			s.Store(), s.EventStore(), s.PermissionsManager(),
		)
		if errors.Is(err, notifications.ErrNoEncryptionKey) {
			log.Warnf("notifications are unavailable: %v", err)
			return nil
		}
		if err != nil {
			log.Fatalf("failed to create notifications module: %v", err)
		}
		m.Start(context.Background())
		if hooked, ok := s.EventStore().(*notifications.HookedStore); ok {
			hooked.SetSink(m.Notify)
		}
		return m
	})
}
