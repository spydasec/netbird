package server

import (
	"context"
	"errors"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/sshrecording"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
)

func (s *BaseServer) SSHRecording() *sshrecording.Module {
	return Create(s, func() *sshrecording.Module {
		m, err := sshrecording.New(
			sshrecording.Config{
				URL:                s.Config.TrafficEvents.URL,
				StoreEncryptionKey: s.Config.DataStoreEncryptionKey,
				DataDir:            s.Config.Datadir,
			},
			s.Store(), s.EventStore(), lazyPeerGroups{s: s}, s.PermissionsManager(),
		)
		if errors.Is(err, sshrecording.ErrNoEncryptionKey) {
			log.Warnf("SSH recording is unavailable: %v", err)
			return nil
		}
		if err != nil {
			log.Fatalf("failed to create SSH recording module: %v", err)
		}
		if notifier, ok := s.AccountManager().(groupsDeletedNotifier); ok {
			notifier.OnGroupsDeleted(m.Settings.GroupsDeleted)
		}
		// Deleting a recorded group would turn recording off for users who may not change settings.
		if guarded, ok := s.AccountManager().(groupDeleteGuarded); ok {
			guarded.OnGroupDelete(func(ctx context.Context, accountID, groupID string) (string, error) {
				used, err := m.Settings.UsesGroup(ctx, accountID, groupID)
				if err != nil || !used {
					return "", err
				}
				return "SSH session recording", nil
			})
		}
		m.Settings.OnChange(func(accountID string) { go s.pushNetbirdConfig(accountID) })
		m.OnStaleRequirement(s.pushNetbirdConfigToPeer)
		nbgrpc.SetSSHRecordingConfigProvider(m)
		m.Start(context.Background())
		return m
	})
}
