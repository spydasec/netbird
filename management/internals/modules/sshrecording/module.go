package sshrecording

import (
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/modules/groupsetting"
	"github.com/netbirdio/netbird/management/internals/modules/peertoken"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/crypt"
	recordergrpc "github.com/netbirdio/netbird/management/internals/modules/sshrecording/grpc"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/live"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/metadata"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/metadata/gormstore"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/storage"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	recorderproto "github.com/netbirdio/netbird/shared/sshrecording/proto"
	nbcrypt "github.com/netbirdio/netbird/util/crypt"
)

const (
	EnvRetentionDays     = "NB_SSH_RECORDING_RETENTION_DAYS"
	defaultRetentionDays = 30
	sweepInterval        = 24 * time.Hour
	recordingsDir        = "ssh-recordings"

	signingDomain  = "netbird-ssh-recording-token-v1"
	castKeyDomain  = "netbird-ssh-recording-cast-v1"
	fieldKeyDomain = "netbird-ssh-recording-fields-v1"
)

var ErrNoEncryptionKey = errors.New("SSH recording needs a store encryption key")

type Config struct {
	URL                string
	StoreEncryptionKey string
	DataDir            string
}

type peerGroupsReader interface {
	GetPeerGroupIDs(ctx context.Context, accountID, peerID string) ([]string, error)
}

type Module struct {
	Settings *groupsetting.Manager

	url       string
	signer    *peertoken.Signer
	store     store.Store
	groups    peerGroupsReader
	meta      metadata.Store
	storage   *storage.Store
	gcm       cipher.AEAD
	live      *live.Hub
	ingest    *recordergrpc.Service
	sessions  *sessionsHandler
	retention time.Duration

	requirements requirementTracker

	stopOnce sync.Once
	cancel   context.CancelFunc
	done     chan struct{}
}

func New(cfg Config, st store.Store, eventStore activity.Store, groups peerGroupsReader, perms permissions.Manager) (*Module, error) {
	if cfg.StoreEncryptionKey == "" {
		return nil, ErrNoEncryptionKey
	}
	gcm, err := crypt.NewCipher(deriveKey(cfg.StoreEncryptionKey, castKeyDomain))
	if err != nil {
		return nil, fmt.Errorf("recording cipher: %w", err)
	}
	fieldEnc, err := nbcrypt.NewFieldEncrypt(deriveKey(cfg.StoreEncryptionKey, fieldKeyDomain))
	if err != nil {
		return nil, fmt.Errorf("recording field encryption: %w", err)
	}
	signer, err := peertoken.NewSigner(cfg.StoreEncryptionKey, signingDomain)
	if err != nil {
		return nil, err
	}

	withDB, ok := eventStore.(interface{ DB() *gorm.DB })
	if !ok {
		return nil, fmt.Errorf("event store %T does not expose its database", eventStore)
	}
	meta, err := gormstore.New(withDB.DB(), fieldEnc)
	if err != nil {
		return nil, err
	}
	files, err := storage.New(filepath.Join(cfg.DataDir, recordingsDir))
	if err != nil {
		return nil, fmt.Errorf("recording storage: %w", err)
	}
	settings, err := groupsetting.NewManager(groupsetting.Options{
		Table:         "fork_ssh_recording_settings",
		Name:          "SSH session recording",
		Enabled:       activity.SSHRecordingEnabled,
		Disabled:      activity.SSHRecordingDisabled,
		GroupsUpdated: activity.SSHRecordingGroupsUpdated,
	}, st, eventStore, perms)
	if err != nil {
		return nil, err
	}
	if cfg.URL == "" {
		log.Warn("SSH recording: no public URL configured; peers required to record will refuse SSH sessions")
	}

	m := &Module{
		Settings:  settings,
		url:       cfg.URL,
		signer:    signer,
		store:     st,
		groups:    groups,
		meta:      meta,
		storage:   files,
		gcm:       gcm,
		live:      live.NewHub(),
		retention: retentionFromEnv(),
	}
	m.sessions = &sessionsHandler{m: m, permissions: perms, events: eventStore, tickets: newLiveTickets(), liveAPI: newLiveAPI(m)}
	m.ingest = recordergrpc.New(&tokenAuthenticator{m: m}, files, meta, gcm, m.live, log.StandardLogger(), recordergrpc.Limits{})
	return m, nil
}

func deriveKey(storeKey, domain string) string {
	mac := hmac.New(sha256.New, []byte(storeKey))
	mac.Write([]byte(domain))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func retentionFromEnv() time.Duration {
	days := defaultRetentionDays
	if v := os.Getenv(EnvRetentionDays); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			log.Warnf("ignoring %s=%q: want a whole number of days, using %d", EnvRetentionDays, v, defaultRetentionDays)
		} else {
			days = n
		}
	}
	return time.Duration(days) * 24 * time.Hour
}

func (m *Module) RegisterGRPC(reg grpc.ServiceRegistrar) {
	recorderproto.RegisterRecorderServiceServer(reg, m.ingest)
}

func (m *Module) RegisterHTTP(router *mux.Router) error {
	groupsetting.RegisterEndpoints(m.Settings, router, "/ssh-recording/settings")
	return m.sessions.register(router)
}

func (m *Module) Start(ctx context.Context) {
	if n, err := m.meta.MarkAllRecordingAsInterrupted(ctx); err != nil {
		log.Warnf("SSH recording: mark interrupted sessions: %v", err)
	} else if n > 0 {
		log.Infof("SSH recording: marked %d session(s) cut off by a restart as interrupted", n)
	}
	ctx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.done = make(chan struct{})
	go m.runSweep(ctx, m.done)
}

func (m *Module) Stop() {
	m.stopOnce.Do(func() {
		if m.cancel == nil {
			return
		}
		m.cancel()
		<-m.done
	})
}

func (m *Module) runSweep(ctx context.Context, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		m.sweep(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Module) sweep(ctx context.Context) {
	paths, err := m.meta.DeleteSessionsBefore(ctx, time.Now().Add(-m.retention))
	if err != nil {
		log.Warnf("SSH recording: retention sweep: %v", err)
		return
	}
	for _, p := range paths {
		if err := m.storage.Delete(p); err != nil {
			log.Warnf("SSH recording: retention sweep: delete recording file: %v", err)
		}
	}
	if len(paths) > 0 {
		log.Infof("SSH recording: retention sweep deleted %d session(s)", len(paths))
	}
}
