package notifications

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	nbcrypt "github.com/netbirdio/netbird/util/crypt"
)

const (
	EnvAllowPrivateTargets = "NB_NOTIFICATIONS_ALLOW_PRIVATE_TARGETS"
	fieldKeyDomain         = "netbird-notifications-field-v1"
)

var ErrNoEncryptionKey = errors.New("notifications need the data store encryption key")

type Config struct {
	StoreEncryptionKey string
}

type Module struct {
	channels     *channelStore
	dispatch     *dispatcher
	handler      *handler
	http         *http.Client
	allowPrivate bool

	stopOnce sync.Once
}

func New(cfg Config, st store.Store, eventStore activity.Store, perms permissions.Manager) (*Module, error) {
	if cfg.StoreEncryptionKey == "" {
		return nil, ErrNoEncryptionKey
	}
	enc, err := nbcrypt.NewFieldEncrypt(deriveKey(cfg.StoreEncryptionKey, fieldKeyDomain))
	if err != nil {
		return nil, fmt.Errorf("notification field encryption: %w", err)
	}
	withDB, ok := st.(interface{ GetDB() *gorm.DB })
	if !ok {
		return nil, fmt.Errorf("store %T does not expose its database", st)
	}
	channels, err := newChannelStore(withDB.GetDB(), enc)
	if err != nil {
		return nil, err
	}

	allowPrivate := allowPrivateFromEnv()
	m := &Module{channels: channels, allowPrivate: allowPrivate, http: newHTTPClient(allowPrivate)}
	m.dispatch = &dispatcher{
		channels: channels,
		store:    st,
		client:   m,
		queue:    make(chan *delivery, queueSize),
		seen:     make(map[string]time.Time),
		limiters: make(map[string]*rate.Limiter),
	}
	m.handler = &handler{m: m, permissions: perms, events: eventStore}
	return m, nil
}

func allowPrivateFromEnv() bool {
	v := os.Getenv(EnvAllowPrivateTargets)
	if v == "" {
		return false
	}
	allow, err := strconv.ParseBool(v)
	if err != nil {
		log.Warnf("failed to parse %s: %v", EnvAllowPrivateTargets, err)
		return false
	}
	if allow {
		log.Warn("notifications: webhooks may reach private addresses and use plain http")
	}
	return allow
}

func deriveKey(storeKey, domain string) string {
	mac := hmac.New(sha256.New, []byte(storeKey))
	mac.Write([]byte(domain))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (m *Module) Start(ctx context.Context) {
	m.dispatch.start(ctx)
}

func (m *Module) Stop() {
	m.stopOnce.Do(m.dispatch.stop)
}

func (m *Module) Notify(ev *activity.Event) {
	m.dispatch.notify(ev)
}

func (m *Module) RegisterHTTP(router *mux.Router) {
	m.handler.register(router)
}

func (m *Module) deliver(ctx context.Context, d *delivery) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	t := d.channel.Target
	switch d.channel.Type {
	case ChannelWebhook:
		return postJSON(ctx, m.http, t.URL, t.Headers, d.n.webhookBody())
	case ChannelSlack:
		return postJSON(ctx, m.http, t.URL, nil, d.n.slackBody())
	default:
		log.Debugf("notifications: %s channels cannot deliver yet", d.channel.Type)
		return nil
	}
}
