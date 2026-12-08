package trafficevents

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
	"github.com/netbirdio/netbird/management/server/integrations/extra_settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

type settingsRecord struct {
	AccountID          string `gorm:"primaryKey"`
	Enabled            bool
	Groups             []string `gorm:"serializer:json"`
	Counters           bool
	ExitNodeCollection bool
	DNSCollection      bool
}

func (settingsRecord) TableName() string {
	return "fork_traffic_event_settings"
}

func recordFromExtra(accountID string, e *types.ExtraSettings) settingsRecord {
	groups := slices.Clone(e.FlowGroups)
	slices.Sort(groups)
	return settingsRecord{
		AccountID:          accountID,
		Enabled:            e.FlowEnabled,
		Groups:             slices.Compact(groups),
		Counters:           e.FlowPacketCounterEnabled,
		ExitNodeCollection: e.FlowENCollectionEnabled,
		DNSCollection:      e.FlowDnsCollectionEnabled,
	}
}

func (r settingsRecord) equal(o settingsRecord) bool {
	return r.Enabled == o.Enabled && slices.Equal(r.Groups, o.Groups) && r.Counters == o.Counters &&
		r.ExitNodeCollection == o.ExitNodeCollection && r.DNSCollection == o.DNSCollection
}

type SettingsManager struct {
	db         *gorm.DB
	store      store.Store
	eventStore activity.Store
	onChange   func(accountID string)
}

func (m *SettingsManager) OnChange(fn func(accountID string)) {
	m.onChange = fn
}

var _ extra_settings.Manager = (*SettingsManager)(nil)

func NewSettingsManager(st store.Store, eventStore activity.Store) (*SettingsManager, error) {
	db, err := gormDB(st)
	if err != nil {
		return nil, err
	}
	if err := db.AutoMigrate(&settingsRecord{}); err != nil {
		return nil, fmt.Errorf("migrate traffic events settings: %w", err)
	}
	return &SettingsManager{db: db, store: st, eventStore: eventStore}, nil
}

func gormDB(st store.Store) (*gorm.DB, error) {
	withDB, ok := st.(interface{ GetDB() *gorm.DB })
	if !ok {
		return nil, fmt.Errorf("store %T does not expose its database", st)
	}
	return withDB.GetDB(), nil
}

func (m *SettingsManager) load(ctx context.Context, accountID string) (settingsRecord, error) {
	var rec settingsRecord
	err := m.db.WithContext(ctx).Where("account_id = ?", accountID).Take(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return settingsRecord{AccountID: accountID}, nil
	}
	if err != nil {
		return settingsRecord{}, fmt.Errorf("load traffic events settings: %w", err)
	}
	return rec, nil
}

func (m *SettingsManager) GetExtraSettings(ctx context.Context, accountID string) (*types.ExtraSettings, error) {
	rec, err := m.load(ctx, accountID)
	if err != nil {
		return nil, err
	}
	return &types.ExtraSettings{
		FlowEnabled:              rec.Enabled,
		FlowGroups:               slices.Clone(rec.Groups),
		FlowPacketCounterEnabled: rec.Counters,
		FlowENCollectionEnabled:  rec.ExitNodeCollection,
		FlowDnsCollectionEnabled: rec.DNSCollection,
	}, nil
}

func (m *SettingsManager) UpdateExtraSettings(ctx context.Context, accountID, userID string, extra *types.ExtraSettings) (bool, error) {
	if extra == nil {
		return false, nil
	}
	old, err := m.load(ctx, accountID)
	if err != nil {
		return false, err
	}
	updated := recordFromExtra(accountID, extra)
	if old.equal(updated) {
		return false, nil
	}

	err = m.db.WithContext(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(&updated).Error
	if err != nil {
		return false, fmt.Errorf("save traffic events settings: %w", err)
	}

	m.storeChangeEvents(ctx, accountID, userID, old, updated)
	if m.onChange != nil {
		m.onChange(accountID)
	}
	return true, nil
}

func (m *SettingsManager) storeChangeEvents(ctx context.Context, accountID, userID string, old, updated settingsRecord) {
	if old.Enabled != updated.Enabled {
		m.storeEvent(ctx, accountID, userID, pick(updated.Enabled, activity.TrafficEventsEnabled, activity.TrafficEventsDisabled), nil)
	}
	if old.Counters != updated.Counters {
		m.storeEvent(ctx, accountID, userID, pick(updated.Counters, activity.TrafficEventsCountersEnabled, activity.TrafficEventsCountersDisabled), nil)
	}
	for _, id := range updated.Groups {
		if !slices.Contains(old.Groups, id) {
			m.storeEvent(ctx, accountID, userID, activity.TrafficEventsGroupAdded, m.groupMeta(ctx, accountID, id))
		}
	}
	for _, id := range old.Groups {
		if !slices.Contains(updated.Groups, id) {
			m.storeEvent(ctx, accountID, userID, activity.TrafficEventsGroupRemoved, m.groupMeta(ctx, accountID, id))
		}
	}
}

func pick(cond bool, ifTrue, ifFalse activity.Activity) activity.Activity {
	if cond {
		return ifTrue
	}
	return ifFalse
}

func (m *SettingsManager) groupMeta(ctx context.Context, accountID, groupID string) map[string]any {
	name := groupID
	if g, err := m.store.GetGroupByID(ctx, store.LockingStrengthNone, accountID, groupID); err == nil {
		name = g.Name
	}
	return map[string]any{"group_id": groupID, "group_name": name}
}

func (m *SettingsManager) storeEvent(ctx context.Context, accountID, userID string, code activity.Activity, meta map[string]any) {
	if m.eventStore == nil {
		return
	}
	_, err := m.eventStore.Save(ctx, &activity.Event{
		Timestamp:   time.Now().UTC(),
		Activity:    code,
		InitiatorID: userID,
		TargetID:    accountID,
		AccountID:   accountID,
		Meta:        meta,
	})
	if err != nil {
		log.WithContext(ctx).Warnf("failed to store traffic events settings event: %v", err)
	}
}

func loggingEnabledFor(extra *types.ExtraSettings, peerGroups []string) bool {
	if extra == nil || !extra.FlowEnabled {
		return false
	}
	if len(extra.FlowGroups) == 0 {
		return true
	}
	for _, g := range peerGroups {
		if slices.Contains(extra.FlowGroups, g) {
			return true
		}
	}
	return false
}
