package notifications

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/activity"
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
	SMTP               nbconfig.SMTPConfig
}

type Module struct {
	channels     *channelStore
	dispatch     *dispatcher
	handler      *handler
	http         *http.Client
	mailer       *mailer
	monitor      *disconnectMonitor
	allowPrivate bool

	stopOnce      sync.Once
	cancelMonitor context.CancelFunc
	monitorDone   chan struct{}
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

	mailer, err := newMailer(cfg.SMTP)
	switch {
	case err != nil:
		// A mail setting must not stop the management server.
		log.Errorf("notifications: email is disabled, the SMTP settings are invalid: %v", err)
	case mailer == nil:
		log.Info("notifications: no SMTP server configured; email channels cannot be enabled")
	default:
		log.Infof("notifications: email is sent through %s (%s)", mailer.addr, mailer.security)
	}

	allowPrivate := allowPrivateFromEnv()
	m := &Module{channels: channels, allowPrivate: allowPrivate, http: newHTTPClient(allowPrivate), mailer: mailer}
	m.dispatch = &dispatcher{
		channels:   channels,
		store:      st,
		client:     m,
		queue:      make(chan *delivery, queueSize),
		seen:       make(map[string]time.Time),
		limiters:   make(map[string]*rate.Limiter),
		gates:      make(map[string]*channelGate),
		emailLimit: rate.NewLimiter(rate.Every(time.Minute/emailsPerMinute), emailsPerMinute),
	}
	m.handler = &handler{m: m, permissions: perms, events: eventStore}
	m.monitor = newDisconnectMonitor(st, channels, m.dispatch)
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
	monitorCtx, cancel := context.WithCancel(ctx)
	m.cancelMonitor, m.monitorDone = cancel, make(chan struct{})
	go m.monitor.run(monitorCtx, m.monitorDone)
}

func (m *Module) Stop() {
	m.stopOnce.Do(func() {
		if m.cancelMonitor != nil {
			m.cancelMonitor()
			<-m.monitorDone
		}
		m.dispatch.stop()
	})
}

func (m *Module) Notify(ev *activity.Event) {
	m.dispatch.notify(ev)
}

func (m *Module) RegisterHTTP(router *mux.Router) {
	m.handler.register(router)
}

func (m *Module) deliver(ctx context.Context, d *delivery) error {
	timeout := sendTimeout
	if d.channel.Type == ChannelEmail {
		timeout = smtpTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	t := d.channel.Target
	switch d.channel.Type {
	case ChannelWebhook:
		if !m.allowPrivate && !strings.HasPrefix(t.URL, "https://") {
			return permanentError{errors.New("webhook URL must use https")}
		}
		return postJSON(ctx, m.http, t.URL, t.Headers, d.n.webhookBody())
	case ChannelSlack:
		return postJSON(ctx, m.http, t.URL, nil, d.n.slackBody())
	case ChannelDiscord:
		return postJSON(ctx, m.http, t.URL, nil, d.n.discordBody())
	case ChannelTeams:
		return postJSON(ctx, m.http, t.URL, nil, d.n.teamsBody())
	case ChannelTelegram:
		return postJSON(ctx, m.http, telegramAPI+"/bot"+t.BotToken+"/sendMessage", nil, d.n.telegramBody(t.ChatID))
	case ChannelNtfy:
		return m.deliverNtfy(ctx, t, d.n)
	case ChannelGotify:
		if err := m.checkScheme(t.URL); err != nil {
			return err
		}
		return postJSON(ctx, m.http, strings.TrimSuffix(t.URL, "/")+"/message",
			map[string]string{"X-Gotify-Key": t.Token}, d.n.gotifyBody())
	case ChannelGoogleChat:
		return postJSON(ctx, m.http, t.URL, nil, d.n.googleChatBody())
	case ChannelMattermost, ChannelRocketChat:
		if err := m.checkScheme(t.URL); err != nil {
			return err
		}
		bold := "**"
		if d.channel.Type == ChannelRocketChat {
			bold = "*"
		}
		return postJSON(ctx, m.http, t.URL, nil, d.n.chatHookBody(bold))
	case ChannelEmail:
		if m.mailer == nil {
			return permanentError{errors.New("no SMTP server is configured")}
		}
		return m.mailer.send(ctx, t.Emails, d.n)
	default:
		return permanentError{fmt.Errorf("unknown channel type %q", d.channel.Type)}
	}
}

// checkScheme repeats the https rule at send time, in case the server's setting changed.
func (m *Module) checkScheme(raw string) error {
	if !m.allowPrivate && !strings.HasPrefix(raw, "https://") {
		return permanentError{errors.New("URL must use https")}
	}
	return nil
}

func (m *Module) deliverNtfy(ctx context.Context, t *Target, n *notification) error {
	if err := m.checkScheme(t.URL); err != nil {
		return err
	}
	u, err := url.Parse(t.URL)
	if err != nil {
		return permanentError{fmt.Errorf("parse ntfy URL: %w", err)}
	}
	base, topic := ntfyEndpoint(u)
	var headers map[string]string
	if t.Token != "" {
		headers = map[string]string{"Authorization": "Bearer " + t.Token}
	}
	return postJSON(ctx, m.http, base, headers, n.ntfyBody(topic))
}
