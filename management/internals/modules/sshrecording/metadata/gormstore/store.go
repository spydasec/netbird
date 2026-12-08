package gormstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/metadata"
	"github.com/netbirdio/netbird/util/crypt"
)

const (
	defaultLimit  = 50
	maxSearchRows = 5000
)

type sessionRow struct {
	ID             string `gorm:"primaryKey"`
	AccountID      string `gorm:"index:idx_ssh_rec_account_started,priority:1"`
	PeerID         string `gorm:"index"`
	PeerName       string
	PeerIP         string
	SourcePeerID   string
	SourcePeerName string
	SourcePeerIP   string
	UserIDHash     string
	OSUsername     string
	StartedAt      time.Time `gorm:"index:idx_ssh_rec_account_started,priority:2;index"`
	EndedAt        *time.Time
	ExitCode       *int32
	CastPath       string
	Cols           int
	Rows           int
	Status         string `gorm:"index"`
}

func (sessionRow) TableName() string {
	return "ssh_recording_sessions"
}

type Store struct {
	db  *gorm.DB
	enc *crypt.FieldEncrypt
}

var _ metadata.Store = (*Store)(nil)

func New(db *gorm.DB, enc *crypt.FieldEncrypt) (*Store, error) {
	if enc == nil {
		return nil, errors.New("field encryption is required")
	}
	if err := db.AutoMigrate(&sessionRow{}); err != nil {
		return nil, fmt.Errorf("migrate SSH recording sessions: %w", err)
	}
	return &Store{db: db, enc: enc}, nil
}

func (s *Store) CreateSession(ctx context.Context, sess *metadata.Session) error {
	if sess.AccountID == "" {
		return errors.New("session has no account")
	}
	osUsername, err := s.enc.Encrypt(sess.OSUsername)
	if err != nil {
		return fmt.Errorf("encrypt os_username: %w", err)
	}
	row := sessionRow{
		ID: sess.ID, AccountID: sess.AccountID, PeerID: sess.PeerID, PeerName: sess.PeerName, PeerIP: sess.PeerIP,
		SourcePeerID: sess.SourcePeerID, SourcePeerName: sess.SourcePeerName, SourcePeerIP: sess.SourcePeerIP,
		UserIDHash: sess.UserIDHash, OSUsername: osUsername, StartedAt: sess.StartedAt.UTC(), EndedAt: sess.EndedAt,
		ExitCode: sess.ExitCode, CastPath: sess.CastPath, Cols: sess.Cols, Rows: sess.Rows, Status: sess.Status,
	}
	if err := s.db.WithContext(ctx).Create(&row).Error; err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	return nil
}

func (s *Store) FinalizeSession(ctx context.Context, id string, endedAt time.Time, exitCode *int32, status string) error {
	ended := endedAt.UTC()
	res := s.db.WithContext(ctx).Model(&sessionRow{}).Where("id = ?", id).
		Updates(map[string]any{"ended_at": ended, "exit_code": exitCode, "status": status})
	if res.Error != nil {
		return fmt.Errorf("finalize session: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return metadata.ErrNotFound
	}
	return nil
}

func (s *Store) GetSession(ctx context.Context, id string) (*metadata.Session, error) {
	var row sessionRow
	err := s.db.WithContext(ctx).Where("id = ?", id).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, metadata.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get session: %w", err)
	}
	return s.toSession(&row)
}

func (s *Store) ListSessions(ctx context.Context, f metadata.ListFilter) ([]*metadata.Session, int, error) {
	if f.AccountID == "" {
		return nil, 0, errors.New("list sessions needs an account")
	}
	q := s.db.WithContext(ctx).Model(&sessionRow{}).Where("account_id = ?", f.AccountID)
	if len(f.Statuses) > 0 {
		q = q.Where("status IN ?", f.Statuses)
	}
	if !f.After.IsZero() {
		q = q.Where("started_at >= ?", f.After.UTC())
	}
	if !f.Before.IsZero() {
		q = q.Where("started_at <= ?", f.Before.UTC())
	}
	q = q.Order("started_at DESC, id DESC")

	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	}

	if f.Query == "" {
		var total int64
		if err := q.Count(&total).Error; err != nil {
			return nil, 0, fmt.Errorf("count sessions: %w", err)
		}
		var rows []sessionRow
		if err := q.Offset(f.Offset).Limit(limit).Find(&rows).Error; err != nil {
			return nil, 0, fmt.Errorf("list sessions: %w", err)
		}
		out, err := s.toSessions(rows)
		return out, int(total), err
	}

	var rows []sessionRow
	if err := q.Limit(maxSearchRows).Find(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("list sessions: %w", err)
	}
	all, err := s.toSessions(rows)
	if err != nil {
		return nil, 0, err
	}
	needle := strings.ToLower(f.Query)
	var matched []*metadata.Session
	for _, sess := range all {
		if matchesQuery(sess, needle) || slices.Contains(f.QueryUserHashes, sess.UserIDHash) {
			matched = append(matched, sess)
		}
	}
	return paginate(matched, limit, f.Offset), len(matched), nil
}

func (s *Store) MarkAllRecordingAsInterrupted(ctx context.Context) (int, error) {
	res := s.db.WithContext(ctx).Model(&sessionRow{}).Where("status = ?", metadata.StatusRecording).
		Updates(map[string]any{"status": metadata.StatusInterrupted, "ended_at": time.Now().UTC()})
	if res.Error != nil {
		return 0, fmt.Errorf("mark interrupted sessions: %w", res.Error)
	}
	return int(res.RowsAffected), nil
}

func (s *Store) DeleteSessionsBefore(ctx context.Context, cutoff time.Time) ([]string, error) {
	var paths []string
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		where := tx.Model(&sessionRow{}).Where("started_at < ? AND status != ?", cutoff.UTC(), metadata.StatusRecording)
		if err := where.Pluck("cast_path", &paths).Error; err != nil {
			return err
		}
		return tx.Where("started_at < ? AND status != ?", cutoff.UTC(), metadata.StatusRecording).Delete(&sessionRow{}).Error
	})
	if err != nil {
		return nil, fmt.Errorf("delete expired sessions: %w", err)
	}
	return paths, nil
}

func (s *Store) Ready(ctx context.Context) error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}

func (s *Store) Close() error {
	return nil
}

func (s *Store) toSessions(rows []sessionRow) ([]*metadata.Session, error) {
	out := make([]*metadata.Session, 0, len(rows))
	for i := range rows {
		sess, err := s.toSession(&rows[i])
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, nil
}

func (s *Store) toSession(row *sessionRow) (*metadata.Session, error) {
	osUsername, err := s.enc.Decrypt(row.OSUsername)
	if err != nil {
		return nil, fmt.Errorf("decrypt os_username: %w", err)
	}
	return &metadata.Session{
		ID: row.ID, AccountID: row.AccountID, PeerID: row.PeerID, PeerName: row.PeerName, PeerIP: row.PeerIP,
		SourcePeerID: row.SourcePeerID, SourcePeerName: row.SourcePeerName, SourcePeerIP: row.SourcePeerIP,
		UserIDHash: row.UserIDHash, OSUsername: osUsername, StartedAt: row.StartedAt.UTC(), EndedAt: row.EndedAt,
		ExitCode: row.ExitCode, CastPath: row.CastPath, Cols: row.Cols, Rows: row.Rows, Status: row.Status,
	}, nil
}

func matchesQuery(sess *metadata.Session, needle string) bool {
	for _, f := range []string{sess.PeerID, sess.PeerName, sess.PeerIP, sess.SourcePeerID, sess.SourcePeerName,
		sess.SourcePeerIP, sess.UserIDHash, sess.OSUsername} {
		if strings.Contains(strings.ToLower(f), needle) {
			return true
		}
	}
	return false
}

func paginate(sessions []*metadata.Session, limit, offset int) []*metadata.Session {
	start := min(max(offset, 0), len(sessions))
	end := min(start+limit, len(sessions))
	return sessions[start:end]
}
