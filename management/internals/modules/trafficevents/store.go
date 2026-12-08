package trafficevents

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const maxSubEvents = 20

type eventRecord struct {
	ID         uint64    `gorm:"primaryKey;autoIncrement"`
	AccountID  string    `gorm:"uniqueIndex:idx_traffic_flow,priority:1;index:idx_traffic_account_time,priority:1"`
	ReporterID string    `gorm:"uniqueIndex:idx_traffic_flow,priority:2"`
	FlowID     string    `gorm:"uniqueIndex:idx_traffic_flow,priority:3"`
	Timestamp  time.Time `gorm:"index:idx_traffic_account_time,priority:2;index:idx_traffic_time"`

	Protocol       int
	Direction      string
	ConnectionType string
	ICMPType       int
	ICMPCode       int
	PolicyID       string
	PolicyName     string
	UserID         string

	Source      endpoint `gorm:"embedded;embeddedPrefix:source_"`
	Destination endpoint `gorm:"embedded;embeddedPrefix:dest_"`

	RxBytes     uint64
	RxPackets   uint64
	TxBytes     uint64
	TxPackets   uint64
	NumOfStarts uint64
	NumOfEnds   uint64
	NumOfDrops  uint64
	HasStart    bool
	HasEnd      bool
	HasDrop     bool
	Aggregated  bool
	WindowStart time.Time
	WindowEnd   time.Time

	SubEvents []subEvent `gorm:"serializer:json"`
}

func (eventRecord) TableName() string {
	return "traffic_events"
}

type seenEvent struct {
	ID         uint64    `gorm:"primaryKey;autoIncrement"`
	AccountID  string    `gorm:"uniqueIndex:idx_traffic_event_id,priority:1"`
	ReporterID string    `gorm:"uniqueIndex:idx_traffic_event_id,priority:2"`
	EventID    string    `gorm:"uniqueIndex:idx_traffic_event_id,priority:3"`
	ReceivedAt time.Time `gorm:"index"`
}

func (seenEvent) TableName() string {
	return "traffic_event_ids"
}

type endpoint struct {
	ID          string
	Type        string
	Name        string
	Address     string
	DNSLabel    string
	OS          string
	CountryCode string
	CityName    string
}

type subEvent struct {
	Type      string    `json:"type"`
	Timestamp time.Time `json:"timestamp"`
}

func (r *eventRecord) merge(n *eventRecord) {
	if n.Aggregated {
		r.RxBytes += n.RxBytes
		r.RxPackets += n.RxPackets
		r.TxBytes += n.TxBytes
		r.TxPackets += n.TxPackets
	} else {
		r.RxBytes = max(r.RxBytes, n.RxBytes)
		r.RxPackets = max(r.RxPackets, n.RxPackets)
		r.TxBytes = max(r.TxBytes, n.TxBytes)
		r.TxPackets = max(r.TxPackets, n.TxPackets)
	}
	r.NumOfStarts += n.NumOfStarts
	r.NumOfEnds += n.NumOfEnds
	r.NumOfDrops += n.NumOfDrops
	r.HasStart = r.HasStart || n.HasStart
	r.HasEnd = r.HasEnd || n.HasEnd
	r.HasDrop = r.HasDrop || n.HasDrop
	r.Aggregated = r.Aggregated || n.Aggregated
	if !n.WindowStart.IsZero() && (r.WindowStart.IsZero() || n.WindowStart.Before(r.WindowStart)) {
		r.WindowStart = n.WindowStart
	}
	if n.WindowEnd.After(r.WindowEnd) {
		r.WindowEnd = n.WindowEnd
	}
	if n.Timestamp.Before(r.Timestamp) {
		r.Timestamp = n.Timestamp
	}
	r.SubEvents = capSubEvents(append(r.SubEvents, n.SubEvents...))
}

func capSubEvents(events []subEvent) []subEvent {
	if len(events) <= maxSubEvents {
		return events
	}
	return append(events[:1:1], events[len(events)-(maxSubEvents-1):]...)
}

type eventStore struct {
	db *gorm.DB
}

func newEventStore(db *gorm.DB) (*eventStore, error) {
	if err := db.AutoMigrate(&eventRecord{}, &seenEvent{}); err != nil {
		return nil, fmt.Errorf("migrate traffic events: %w", err)
	}
	return &eventStore{db: db}, nil
}

func (s *eventStore) save(ctx context.Context, eventID string, rec *eventRecord) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		seen := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&seenEvent{
			AccountID: rec.AccountID, ReporterID: rec.ReporterID, EventID: eventID, ReceivedAt: time.Now().UTC(),
		})
		if seen.Error != nil {
			return seen.Error
		}
		if seen.RowsAffected == 0 {
			return nil
		}

		var existing eventRecord
		err := tx.Where("account_id = ? AND reporter_id = ? AND flow_id = ?", rec.AccountID, rec.ReporterID, rec.FlowID).
			Take(&existing).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return tx.Create(rec).Error
		}
		if err != nil {
			return err
		}
		existing.merge(rec)
		return tx.Save(&existing).Error
	})
}

type eventFilter struct {
	UserIDs        []string
	ReporterID     string
	SourceID       string
	DestinationID  string
	Protocol       *int
	Type           string
	ConnectionType string
	Direction      string
	Search         string
	SearchUserIDs  []string
	Start          time.Time
	End            time.Time
	Page           int
	PageSize       int
}

func (s *eventStore) list(ctx context.Context, accountID string, f eventFilter) ([]eventRecord, int64, error) {
	q := s.db.WithContext(ctx).Model(&eventRecord{}).Where("account_id = ?", accountID)
	q = applyEventFilter(q, f)

	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count traffic events: %w", err)
	}

	var records []eventRecord
	err := q.Order("timestamp DESC, id DESC").Offset((f.Page - 1) * f.PageSize).Limit(f.PageSize).Find(&records).Error
	if err != nil {
		return nil, 0, fmt.Errorf("list traffic events: %w", err)
	}
	return records, total, nil
}

var typeColumns = map[string]string{
	"TYPE_START": "has_start",
	"TYPE_END":   "has_end",
	"TYPE_DROP":  "has_drop",
}

func applyEventFilter(q *gorm.DB, f eventFilter) *gorm.DB {
	for column, value := range map[string]string{
		"reporter_id":     f.ReporterID,
		"source_id":       f.SourceID,
		"dest_id":         f.DestinationID,
		"connection_type": f.ConnectionType,
		"direction":       f.Direction,
	} {
		if value != "" {
			q = q.Where(column+" = ?", value)
		}
	}
	if f.UserIDs != nil {
		q = q.Where("user_id IN ?", f.UserIDs)
	}
	if f.Protocol != nil {
		q = q.Where("protocol = ?", *f.Protocol)
	}
	if column, ok := typeColumns[f.Type]; ok {
		q = q.Where(column+" = ?", true)
	}
	if !f.Start.IsZero() {
		q = q.Where("timestamp >= ?", f.Start.UTC())
	}
	if !f.End.IsZero() {
		q = q.Where("timestamp <= ?", f.End.UTC())
	}
	if f.Search != "" {
		like := "%" + escapeLike(strings.ToLower(f.Search)) + "%"
		cond := "LOWER(source_name) LIKE ? ESCAPE '\\' OR LOWER(dest_name) LIKE ? ESCAPE '\\' OR " +
			"source_address LIKE ? ESCAPE '\\' OR dest_address LIKE ? ESCAPE '\\'"
		args := []any{like, like, like, like}
		if len(f.SearchUserIDs) > 0 {
			cond += " OR user_id IN ?"
			args = append(args, f.SearchUserIDs)
		}
		q = q.Where("("+cond+")", args...)
	}
	return q
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func (s *eventStore) deleteBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	cutoff = cutoff.UTC()
	deleted, err := deleteBatches(ctx, s.db, &eventRecord{}, "timestamp", cutoff)
	if err != nil {
		return deleted, fmt.Errorf("delete old traffic events: %w", err)
	}
	if _, err := deleteBatches(ctx, s.db, &seenEvent{}, "received_at", cutoff); err != nil {
		return deleted, fmt.Errorf("delete old traffic event ids: %w", err)
	}
	return deleted, nil
}

func deleteBatches(ctx context.Context, db *gorm.DB, model any, column string, cutoff time.Time) (int64, error) {
	const batch = 5000
	var deleted int64
	for {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		ids := db.Model(model).Select("id").Where(column+" < ?", cutoff).Limit(batch)
		res := db.WithContext(ctx).Where("id IN (?)", ids).Delete(model)
		if res.Error != nil {
			return deleted, res.Error
		}
		deleted += res.RowsAffected
		if res.RowsAffected < batch {
			return deleted, nil
		}
	}
}
