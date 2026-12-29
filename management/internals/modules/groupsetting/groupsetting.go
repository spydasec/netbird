package groupsetting

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/status"
)

type Setting struct {
	AccountID string `gorm:"primaryKey"`
	Enabled   bool
	Groups    []string `gorm:"serializer:json"`
}

func (s *Setting) AllowsAny(peerGroups []string) bool {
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

type Options struct {
	Table                            string
	Name                             string
	Enabled, Disabled, GroupsUpdated activity.Activity
	Apply                            func(ctx context.Context, accountID string, enabled bool, groups []string) error
}

type Manager struct {
	opts        Options
	db          *gorm.DB
	store       store.Store
	eventStore  activity.Store
	permissions permissions.Manager
	onChange    func(accountID string)
	decisions   decisionTracker
	locks       sync.Map
}

func NewManager(opts Options, st store.Store, eventStore activity.Store, perms permissions.Manager) (*Manager, error) {
	if opts.Table == "" || opts.Name == "" {
		return nil, errors.New("group setting needs a table and a name")
	}
	withDB, ok := st.(interface{ GetDB() *gorm.DB })
	if !ok {
		return nil, fmt.Errorf("store %T does not expose its database", st)
	}
	db := withDB.GetDB()
	if err := db.Table(opts.Table).AutoMigrate(&Setting{}); err != nil {
		return nil, fmt.Errorf("migrate %s settings: %w", opts.Name, err)
	}
	return &Manager{opts: opts, db: db, store: st, eventStore: eventStore, permissions: perms}, nil
}

func (m *Manager) OnChange(fn func(accountID string)) {
	m.onChange = fn
}

func (m *Manager) Load(ctx context.Context, accountID string) (*Setting, error) {
	var s Setting
	err := m.db.WithContext(ctx).Table(m.opts.Table).Where("account_id = ?", accountID).Take(&s).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return &Setting{AccountID: accountID, Groups: []string{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load %s settings: %w", m.opts.Name, err)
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

func (m *Manager) Get(ctx context.Context, accountID, userID string) (*Setting, error) {
	if err := m.checkPermission(ctx, accountID, userID, operations.Read); err != nil {
		return nil, err
	}
	return m.Load(ctx, accountID)
}

func (m *Manager) Update(ctx context.Context, accountID, userID string, enabled bool, groups []string) (*Setting, error) {
	if err := m.checkPermission(ctx, accountID, userID, operations.Update); err != nil {
		return nil, err
	}
	groups = normalize(groups)
	if enabled && len(groups) == 0 {
		return nil, status.Errorf(status.InvalidArgument, "select at least one peer group to enable %s", m.opts.Name)
	}
	if enabled {
		found, err := m.store.GetGroupsByIDs(ctx, store.LockingStrengthNone, accountID, groups)
		if err != nil {
			return nil, err
		}
		if len(found) != len(groups) {
			return nil, status.Errorf(status.InvalidArgument, "%s groups must exist", m.opts.Name)
		}
	}
	return m.apply(ctx, accountID, userID, enabled, groups)
}

func (m *Manager) lock(accountID string) func() {
	mu, _ := m.locks.LoadOrStore(accountID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

func (m *Manager) save(ctx context.Context, s *Setting) error {
	if err := m.db.WithContext(ctx).Table(m.opts.Table).Clauses(clause.OnConflict{UpdateAll: true}).Create(s).Error; err != nil {
		return fmt.Errorf("save %s settings: %w", m.opts.Name, err)
	}
	return nil
}

func (m *Manager) apply(ctx context.Context, accountID, userID string, enabled bool, groups []string) (*Setting, error) {
	defer m.lock(accountID)()

	old, err := m.Load(ctx, accountID)
	if err != nil {
		return nil, err
	}
	updated := &Setting{AccountID: accountID, Enabled: enabled, Groups: groups}
	if old.Enabled == updated.Enabled && slices.Equal(old.Groups, updated.Groups) {
		return old, nil
	}

	if err := m.save(ctx, updated); err != nil {
		return nil, err
	}
	if m.opts.Apply != nil {
		if err := m.opts.Apply(ctx, accountID, enabled, groups); err != nil {
			if rbErr := m.save(ctx, old); rbErr != nil {
				log.WithContext(ctx).Errorf("%s: restore settings of account %s: %v", m.opts.Name, accountID, rbErr)
			}
			return nil, err
		}
	}

	m.storeEvents(ctx, accountID, userID, old, updated)
	if m.onChange != nil {
		m.onChange(accountID)
	}
	return updated, nil
}

func (m *Manager) ReapplyAll(ctx context.Context) {
	if m.opts.Apply == nil {
		return
	}
	var ids []string
	if err := m.db.WithContext(ctx).Table(m.opts.Table).Pluck("account_id", &ids).Error; err != nil {
		log.Warnf("%s: load settings to reapply: %v", m.opts.Name, err)
		return
	}
	for _, id := range ids {
		if err := m.reapply(ctx, id); err != nil {
			log.Warnf("%s: reapply for account %s: %v", m.opts.Name, id, err)
		}
	}
}

func (m *Manager) reapply(ctx context.Context, accountID string) error {
	defer m.lock(accountID)()
	s, err := m.Load(ctx, accountID)
	if err != nil {
		return err
	}
	return m.opts.Apply(ctx, accountID, s.Enabled, s.Groups)
}

func (m *Manager) UsesGroup(ctx context.Context, accountID, groupID string) (bool, error) {
	s, err := m.Load(ctx, accountID)
	if err != nil {
		return false, err
	}
	return s.Enabled && slices.Contains(s.Groups, groupID), nil
}

func (m *Manager) GroupsDeleted(ctx context.Context, accountID string, deleted []string) {
	s, err := m.Load(ctx, accountID)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to update %s groups after group deletion: %v", m.opts.Name, err)
		return
	}
	remaining := slices.DeleteFunc(slices.Clone(s.Groups), func(id string) bool { return slices.Contains(deleted, id) })
	if len(remaining) == len(s.Groups) {
		return
	}
	enabled := s.Enabled && len(remaining) > 0
	if _, err := m.apply(ctx, accountID, activity.SystemInitiator, enabled, remaining); err != nil {
		log.WithContext(ctx).Errorf("failed to update %s groups after group deletion: %v", m.opts.Name, err)
	}
}

func normalize(groups []string) []string {
	out := slices.Clone(groups)
	slices.Sort(out)
	out = slices.Compact(out)
	return slices.DeleteFunc(out, func(id string) bool { return id == "" })
}

func (m *Manager) storeEvents(ctx context.Context, accountID, userID string, old, updated *Setting) {
	code := m.opts.GroupsUpdated
	switch {
	case !old.Enabled && updated.Enabled:
		code = m.opts.Enabled
	case old.Enabled && !updated.Enabled:
		code = m.opts.Disabled
	}
	if m.eventStore == nil {
		return
	}
	_, err := m.eventStore.Save(ctx, &activity.Event{
		Timestamp:   time.Now().UTC(),
		Activity:    code,
		InitiatorID: userID,
		TargetID:    accountID,
		AccountID:   accountID,
		Meta:        map[string]any{"groups": m.groupNames(ctx, accountID, updated.Groups)},
	})
	if err != nil {
		log.WithContext(ctx).Warnf("failed to store %s settings event: %v", m.opts.Name, err)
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
