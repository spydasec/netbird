// Package birddrop holds the account-wide BirdDrop setting: it maintains the hidden
// policy that connects the allowed groups and tells each peer whether BirdDrop is allowed.
package birddrop

import (
	"context"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/groupsetting"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/store"
	mgmproto "github.com/netbirdio/netbird/shared/management/proto"
)

// Settings is an account's BirdDrop setting.
type Settings = groupsetting.Setting

// PolicySyncer maintains the hidden policy that connects the allowed groups.
type PolicySyncer interface {
	SyncBirdDropPolicy(ctx context.Context, accountID string, enabled bool, groups []string) error
}

// Manager reads and changes the BirdDrop setting.
type Manager struct {
	*groupsetting.Manager
	store store.Store
}

// NewManager creates the settings table in the main store if needed.
func NewManager(st store.Store, eventStore activity.Store, perms permissions.Manager, policy PolicySyncer) (*Manager, error) {
	m, err := groupsetting.NewManager(groupsetting.Options{
		Table:         "fork_birddrop_settings",
		Name:          "BirdDrop",
		Enabled:       activity.BirdDropEnabled,
		Disabled:      activity.BirdDropDisabled,
		GroupsUpdated: activity.BirdDropGroupsUpdated,
		Apply:         policy.SyncBirdDropPolicy,
	}, st, eventStore, perms)
	if err != nil {
		return nil, err
	}
	return &Manager{Manager: m, store: st}, nil
}

// Config returns the BirdDrop decision sent to a peer. It fails closed: when the
// setting cannot be read, the peer is told BirdDrop is not allowed.
func (m *Manager) Config(peerID string, peerGroups []string) *mgmproto.BirdDropConfig {
	ctx := context.Background()
	accountID, err := m.store.GetAccountIDByPeerID(ctx, store.LockingStrengthNone, peerID)
	if err != nil {
		log.Debugf("BirdDrop: account of peer %s not found: %v", peerID, err)
		return &mgmproto.BirdDropConfig{}
	}
	s, err := m.Load(ctx, accountID)
	if err != nil {
		log.Warnf("BirdDrop: %v", err)
		return &mgmproto.BirdDropConfig{}
	}
	allowed := s.AllowsAny(peerGroups)
	m.Sent(peerID, accountID, allowed)
	return &mgmproto.BirdDropConfig{Allowed: allowed}
}
