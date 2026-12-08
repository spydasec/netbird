package birddrop

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	mgmproto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/status"
)

type Settings struct {
	AccountID string `gorm:"primaryKey"`
	Enabled   bool
	Groups    []string `gorm:"serializer:json"`
}

func (Settings) TableName() string {
	return "fork_birddrop_settings"
}

type PolicySyncer interface {
	SyncBirdDropPolicy(ctx context.Context, accountID string, enabled bool, groups []string) error
}

type Manager struct {
	db          *gorm.DB
	store       store.Store
	eventStore  activity.Store
	permissions permissions.Manager
	policy      PolicySyncer
	onChange    func(accountID string)
}

func NewManager(st store.Store, eventStore activity.Store, perms permissions.Manager, policy PolicySyncer) (*Manager, error) {
	withDB, ok := st.(interface{ GetDB() *gorm.DB })
	if !ok {
		return nil, fmt.Errorf("store %T does not expose its database", st)
	}
	db := withDB.GetDB()
	if err := db.AutoMigrate(&Settings{}); err != nil {
		return nil, fmt.Errorf("migrate BirdDrop settings: %w", err)
	}
	return &Manager{db: db, store: st, eventStore: eventStore, permissions: perms, policy: policy}, nil
}

func (m *Manager) OnChange(fn func(accountID string)) {
	m.onChange = fn
}

func (m *Manager) load(ctx context.Context, accountID string) (*Settings, error) {
	var s Settings
	err := m.db.WithContext(ctx).Where("account_id = ?", accountID).Take(&s).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return &Settings{AccountID: accountID, Groups: []string{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load BirdDrop settings: %w", err)
	}
	if s.Groups == nil {
		s.Groups = []string{}
	}
	return &s, nil
}

func (m *Manager) checkPermission(ctx context.Context, accountID, userID string, op operations.Operation) error {
	allowed, _, err := m.permissions.ValidateUserPermissions(ctx, accountID, userID, modules.Settings, op)
	if err != nil {
		return status.NewPermissionValidationError(err)
	}
	if !allowed {
		return status.NewPermissionDeniedError()
	}
	return nil
}

func (m *Manager) Get(ctx context.Context, accountID, userID string) (*Settings, error) {
	if err := m.checkPermission(ctx, accountID, userID, operations.Read); err != nil {
		return nil, err
	}
	return m.load(ctx, accountID)
}

func (m *Manager) Update(ctx context.Context, accountID, userID string, enabled bool, groups []string) (*Settings, error) {
	if err := m.checkPermission(ctx, accountID, userID, operations.Update); err != nil {
		return nil, err
	}
	groups = normalize(groups)
	if enabled && len(groups) == 0 {
		return nil, status.Errorf(status.InvalidArgument, "select at least one peer group to enable BirdDrop")
	}
	return m.apply(ctx, accountID, userID, enabled, groups)
}

func (m *Manager) apply(ctx context.Context, accountID, userID string, enabled bool, groups []string) (*Settings, error) {
	old, err := m.load(ctx, accountID)
	if err != nil {
		return nil, err
	}
	updated := &Settings{AccountID: accountID, Enabled: enabled, Groups: groups}
	if old.Enabled == updated.Enabled && slices.Equal(old.Groups, updated.Groups) {
		return old, nil
	}

	if err := m.policy.SyncBirdDropPolicy(ctx, accountID, enabled, groups); err != nil {
		return nil, err
	}
	if err := m.db.WithContext(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(updated).Error; err != nil {
		return nil, fmt.Errorf("save BirdDrop settings: %w", err)
	}

	m.storeEvents(ctx, accountID, userID, old, updated)
	if m.onChange != nil {
		m.onChange(accountID)
	}
	return updated, nil
}

func (m *Manager) GroupsDeleted(ctx context.Context, accountID string, deleted []string) {
	s, err := m.load(ctx, accountID)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to update BirdDrop groups after group deletion: %v", err)
		return
	}
	remaining := slices.DeleteFunc(slices.Clone(s.Groups), func(id string) bool { return slices.Contains(deleted, id) })
	if len(remaining) == len(s.Groups) {
		return
	}
	enabled := s.Enabled && len(remaining) > 0
	if _, err := m.apply(ctx, accountID, activity.SystemInitiator, enabled, remaining); err != nil {
		log.WithContext(ctx).Errorf("failed to update BirdDrop groups after group deletion: %v", err)
	}
}

func normalize(groups []string) []string {
	out := slices.Clone(groups)
	slices.Sort(out)
	out = slices.Compact(out)
	return slices.DeleteFunc(out, func(id string) bool { return id == "" })
}

func (m *Manager) storeEvents(ctx context.Context, accountID, userID string, old, updated *Settings) {
	switch {
	case !old.Enabled && updated.Enabled:
		m.storeEvent(ctx, accountID, userID, activity.BirdDropEnabled, updated)
	case old.Enabled && !updated.Enabled:
		m.storeEvent(ctx, accountID, userID, activity.BirdDropDisabled, updated)
	default:
		m.storeEvent(ctx, accountID, userID, activity.BirdDropGroupsUpdated, updated)
	}
}

func (m *Manager) storeEvent(ctx context.Context, accountID, userID string, code activity.Activity, s *Settings) {
	if m.eventStore == nil {
		return
	}
	_, err := m.eventStore.Save(ctx, &activity.Event{
		Timestamp:   time.Now().UTC(),
		Activity:    code,
		InitiatorID: userID,
		TargetID:    accountID,
		AccountID:   accountID,
		Meta:        map[string]any{"groups": m.groupNames(ctx, accountID, s.Groups)},
	})
	if err != nil {
		log.WithContext(ctx).Warnf("failed to store BirdDrop settings event: %v", err)
	}
}

func (m *Manager) groupNames(ctx context.Context, accountID string, ids []string) []string {
	names := make([]string, 0, len(ids))
	found, err := m.store.GetGroupsByIDs(ctx, store.LockingStrengthNone, accountID, ids)
	for _, id := range ids {
		if g, ok := found[id]; ok && err == nil {
			names = append(names, g.Name)
		} else {
			names = append(names, id)
		}
	}
	return names
}

func (m *Manager) Config(peerID string, peerGroups []string) *mgmproto.BirdDropConfig {
	ctx := context.Background()
	accountID, err := m.store.GetAccountIDByPeerID(ctx, store.LockingStrengthNone, peerID)
	if err != nil {
		log.Debugf("BirdDrop: account of peer %s not found: %v", peerID, err)
		return &mgmproto.BirdDropConfig{}
	}
	s, err := m.load(ctx, accountID)
	if err != nil {
		log.Warnf("BirdDrop: %v", err)
		return &mgmproto.BirdDropConfig{}
	}
	return &mgmproto.BirdDropConfig{Allowed: allowedFor(s, peerGroups)}
}

func allowedFor(s *Settings, peerGroups []string) bool {
	if !s.Enabled {
		return false
	}
	for _, g := range peerGroups {
		if slices.Contains(s.Groups, g) {
			return true
		}
	}
	return false
}
