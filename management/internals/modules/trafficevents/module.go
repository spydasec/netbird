package trafficevents

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"gorm.io/gorm"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/internals/modules/peertoken"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/store"
)

const (
	// tokenDomain keeps traffic events tokens from being accepted by other services.
	tokenDomain = "netbird-traffic-events-token-v1"

	EnvRetentionDays     = "NB_TRAFFIC_EVENTS_RETENTION_DAYS"
	defaultRetentionDays = 30
	cleanupInterval      = time.Hour
)

type Config struct {
	// URL is the public address clients send events to, e.g. https://netbird.example.com:443.
	// Empty leaves clients without a flow config.
	URL string
	// StoreEncryptionKey seeds the token signing key.
	StoreEncryptionKey string
}

type Module struct {
	Settings *SettingsManager
	Flow     *FlowConfigProvider

	receiver  *receiver
	handler   *handler
	events    *eventStore
	retention time.Duration

	stopOnce sync.Once
	cancel   context.CancelFunc
	done     chan struct{}
}

func New(cfg Config, st store.Store, eventStore activity.Store, groups peerGroupsReader, perms permissions.Manager) (*Module, error) {
	settings, err := NewSettingsManager(st, eventStore)
	if err != nil {
		return nil, err
	}
	withDB, ok := eventStore.(interface{ DB() *gorm.DB })
	if !ok {
		return nil, fmt.Errorf("event store %T does not expose its database", eventStore)
	}
	events, err := newEventStore(withDB.DB())
	if err != nil {
		return nil, err
	}
	signer, err := peertoken.NewSigner(cfg.StoreEncryptionKey, tokenDomain)
	if err != nil {
		return nil, err
	}
	if cfg.URL == "" {
		log.Warn("traffic events: no public URL configured, peers will not send traffic events")
	}

	return &Module{
		Settings: settings,
		Flow:     &FlowConfigProvider{url: cfg.URL, signer: signer},
		receiver: &receiver{store: st, settings: settings, groups: groups, signer: signer, enricher: newEnricher(st),
			events: events, reauthorizeEvery: reauthorizeInterval},
		handler:   &handler{events: events, store: st, permissions: perms},
		events:    events,
		retention: retentionFromEnv(),
	}, nil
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

// RegisterGRPC registers the flow receiver on the management gRPC server.
func (m *Module) RegisterGRPC(reg grpc.ServiceRegistrar) {
	flowproto.RegisterFlowServiceServer(reg, m.receiver)
}

// RegisterHTTP registers the REST endpoint on the /api router.
func (m *Module) RegisterHTTP(router *mux.Router) {
	m.handler.register(router)
}

// Start runs the retention cleanup until Stop.
func (m *Module) Start(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.done = make(chan struct{})
	go m.runCleanup(ctx, m.done)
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

func (m *Module) runCleanup(ctx context.Context, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(cleanupInterval)
	defer ticker.Stop()
	for {
		m.cleanup(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Module) cleanup(ctx context.Context) {
	deleted, err := m.events.deleteBefore(ctx, time.Now().Add(-m.retention))
	if err != nil {
		log.WithContext(ctx).Warnf("traffic events cleanup: %v", err)
		return
	}
	if deleted > 0 {
		log.WithContext(ctx).Debugf("traffic events cleanup removed %d events", deleted)
	}
}
