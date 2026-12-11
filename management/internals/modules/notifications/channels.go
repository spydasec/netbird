package notifications

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	nbcrypt "github.com/netbirdio/netbird/util/crypt"
)

type ChannelType string

const (
	ChannelEmail      ChannelType = "email"
	ChannelWebhook    ChannelType = "webhook"
	ChannelSlack      ChannelType = "slack"
	ChannelDiscord    ChannelType = "discord"
	ChannelTeams      ChannelType = "teams"
	ChannelTelegram   ChannelType = "telegram"
	ChannelNtfy       ChannelType = "ntfy"
	ChannelGotify     ChannelType = "gotify"
	ChannelGoogleChat ChannelType = "google_chat"
	ChannelMattermost ChannelType = "mattermost"
	ChannelRocketChat ChannelType = "rocketchat"
)

const (
	channelsTable         = "notification_channels"
	maxChannelsPerAccount = 10
	maxEmails             = 20
	maxHeaders            = 20
	maxHeaderValueLen     = 4096
	maxURLLen             = 2048
	masked                = "****"
)

var (
	slackHosts   = []string{"hooks.slack.com", "hooks.slack-gov.com"}
	discordHosts = []string{"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}
	// Teams Workflows webhooks are served from Power Automate, under these domains.
	teamsHostSuffixes = []string{".logic.azure.com", ".api.powerplatform.com", ".logic.azure.us", ".api.powerplatform.us"}
	telegramToken     = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,64}$`)
	telegramChat      = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
	ntfyTopic         = regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`)
	appToken          = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{1,256}$`)
)

var reservedHeaders = []string{"host", "content-length", "content-type", "transfer-encoding", "connection"}

type Target struct {
	Emails   []string          `json:"emails,omitempty"`
	URL      string            `json:"url,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	BotToken string            `json:"bot_token,omitempty"`
	ChatID   string            `json:"chat_id,omitempty"`
	Token    string            `json:"token,omitempty"`
}

type Channel struct {
	ID         string
	AccountID  string
	Type       ChannelType
	Target     *Target
	EventTypes []EventType
	Enabled    bool
}

func (c *Channel) subscribes(t EventType) bool {
	return c.Enabled && c.Target != nil && slices.Contains(c.EventTypes, t)
}

type channelRow struct {
	ID         string `gorm:"primaryKey"`
	AccountID  string `gorm:"index"`
	Type       string
	Target     string      // encrypted JSON
	EventTypes []EventType `gorm:"serializer:json"`
	Enabled    bool
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

var errNotFound = errors.New("notification channel not found")

type channelStore struct {
	db  *gorm.DB
	enc *nbcrypt.FieldEncrypt
}

func newChannelStore(db *gorm.DB, enc *nbcrypt.FieldEncrypt) (*channelStore, error) {
	if err := db.Table(channelsTable).AutoMigrate(&channelRow{}); err != nil {
		return nil, fmt.Errorf("migrate notification channels: %w", err)
	}
	return &channelStore{db: db, enc: enc}, nil
}

func (s *channelStore) table(ctx context.Context) *gorm.DB {
	return s.db.WithContext(ctx).Table(channelsTable)
}

func (s *channelStore) list(ctx context.Context, accountID string) ([]*Channel, error) {
	var rows []channelRow
	if err := s.table(ctx).Where("account_id = ?", accountID).Order("created_at").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list notification channels: %w", err)
	}
	out := make([]*Channel, 0, len(rows))
	for i := range rows {
		c, err := s.fromRow(&rows[i])
		if err != nil {
			// One unreadable channel must not silence the account's others.
			log.Warnf("notifications: skipping channel %s: %v", rows[i].ID, err)
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func (s *channelStore) get(ctx context.Context, accountID, id string) (*Channel, error) {
	var row channelRow
	err := s.table(ctx).Where("account_id = ? AND id = ?", accountID, id).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get notification channel: %w", err)
	}
	return s.fromRow(&row)
}

func (s *channelStore) create(ctx context.Context, c *Channel) error {
	row, err := s.toRow(c)
	if err != nil {
		return err
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var n int64
		if err := tx.Table(channelsTable).Where("account_id = ?", c.AccountID).Count(&n).Error; err != nil {
			return fmt.Errorf("count notification channels: %w", err)
		}
		if n >= maxChannelsPerAccount {
			return fmt.Errorf("%w: at most %d notification channels per account", errInvalid, maxChannelsPerAccount)
		}
		row.CreatedAt = time.Now().UTC()
		row.UpdatedAt = row.CreatedAt
		return tx.Table(channelsTable).Create(row).Error
	})
}

func (s *channelStore) update(ctx context.Context, c *Channel) error {
	row, err := s.toRow(c)
	if err != nil {
		return err
	}
	row.UpdatedAt = time.Now().UTC()
	// A struct, not a map, so the event types go through their JSON serializer.
	res := s.table(ctx).Where("account_id = ? AND id = ?", c.AccountID, c.ID).
		Select("target", "event_types", "enabled", "updated_at").Updates(row)
	if res.Error != nil {
		return fmt.Errorf("update notification channel: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return errNotFound
	}
	return nil
}

func (s *channelStore) delete(ctx context.Context, accountID, id string) error {
	res := s.table(ctx).Where("account_id = ? AND id = ?", accountID, id).Delete(&channelRow{})
	if res.Error != nil {
		return fmt.Errorf("delete notification channel: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return errNotFound
	}
	return nil
}

func (s *channelStore) toRow(c *Channel) (*channelRow, error) {
	row := &channelRow{ID: c.ID, AccountID: c.AccountID, Type: string(c.Type), EventTypes: c.EventTypes, Enabled: c.Enabled}
	if row.EventTypes == nil {
		row.EventTypes = []EventType{}
	}
	if c.Target == nil {
		return row, nil
	}
	raw, err := json.Marshal(c.Target)
	if err != nil {
		return nil, fmt.Errorf("encode channel target: %w", err)
	}
	if row.Target, err = s.enc.Encrypt(string(raw)); err != nil {
		return nil, fmt.Errorf("encrypt channel target: %w", err)
	}
	return row, nil
}

func (s *channelStore) fromRow(row *channelRow) (*Channel, error) {
	c := &Channel{ID: row.ID, AccountID: row.AccountID, Type: ChannelType(row.Type), EventTypes: row.EventTypes, Enabled: row.Enabled}
	if row.Target == "" {
		return c, nil
	}
	raw, err := s.enc.Decrypt(row.Target)
	if err != nil {
		return nil, fmt.Errorf("decrypt channel target: %w", err)
	}
	c.Target = &Target{}
	if err := json.Unmarshal([]byte(raw), c.Target); err != nil {
		return nil, fmt.Errorf("decode channel target: %w", err)
	}
	return c, nil
}

func newChannelID() string {
	return xid.New().String()
}

var errInvalid = errors.New("invalid notification channel")

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errInvalid, fmt.Sprintf(format, args...))
}

// validate checks a channel before it is stored.
func (c *Channel) validate(opts validateOptions) error {
	switch c.Type {
	case ChannelEmail, ChannelWebhook, ChannelSlack, ChannelDiscord, ChannelTeams, ChannelTelegram,
		ChannelNtfy, ChannelGotify, ChannelGoogleChat, ChannelMattermost, ChannelRocketChat:
	default:
		return invalidf("unknown channel type %q", c.Type)
	}
	for _, t := range c.EventTypes {
		if !t.valid() {
			return invalidf("unknown event type %q", t)
		}
	}
	// The dashboard creates channels, and removes the last recipient, without a target.
	if c.Target == nil {
		return nil
	}
	if c.Type != ChannelTelegram && (c.Target.BotToken != "" || c.Target.ChatID != "") {
		return invalidf("only a Telegram channel takes a bot token and chat ID")
	}
	if c.Type != ChannelNtfy && c.Type != ChannelGotify && c.Target.Token != "" {
		return invalidf("only ntfy and Gotify channels take a token")
	}
	switch c.Type {
	case ChannelEmail:
		if c.Enabled && !opts.emailAvailable {
			return invalidf("email is not set up on this server: configure an SMTP server first")
		}
		return validateEmails(c.Target)
	case ChannelSlack:
		return validateSlack(c.Target)
	case ChannelDiscord:
		return validateDiscord(c.Target)
	case ChannelTeams:
		return validateTeams(c.Target)
	case ChannelTelegram:
		return validateTelegram(c.Target)
	case ChannelNtfy:
		return validateNtfy(c.Target, opts.allowPrivate)
	case ChannelGotify:
		return validateGotify(c.Target, opts.allowPrivate)
	case ChannelGoogleChat:
		return validateGoogleChat(c.Target)
	case ChannelMattermost:
		return validateChatHook(c.Target, opts.allowPrivate, "Mattermost")
	case ChannelRocketChat:
		return validateChatHook(c.Target, opts.allowPrivate, "Rocket.Chat")
	default:
		return validateWebhook(c.Target, opts.allowPrivate)
	}
}

type validateOptions struct {
	allowPrivate   bool
	emailAvailable bool
}

func validateEmails(t *Target) error {
	if t.URL != "" || len(t.Headers) > 0 {
		return invalidf("an email channel takes only email addresses")
	}
	if len(t.Emails) == 0 || len(t.Emails) > maxEmails {
		return invalidf("an email channel needs 1 to %d addresses", maxEmails)
	}
	for _, e := range t.Emails {
		addr, err := mail.ParseAddress(e)
		if err != nil || addr.Address != e || addr.Name != "" {
			return invalidf("invalid email address %q", e)
		}
	}
	return nil
}

func validateSlack(t *Target) error {
	if len(t.Emails) > 0 || len(t.Headers) > 0 {
		return invalidf("a Slack channel takes only a webhook URL")
	}
	u, err := parseTargetURL(t.URL)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || !slices.Contains(slackHosts, strings.ToLower(u.Hostname())) || u.Port() != "" {
		return invalidf("a Slack channel must use a Slack incoming webhook URL (https://hooks.slack.com/...)")
	}
	return nil
}

func validateTeams(t *Target) error {
	if len(t.Emails) > 0 || len(t.Headers) > 0 || t.BotToken != "" || t.ChatID != "" {
		return invalidf("a Teams channel takes only a Workflows webhook URL")
	}
	u, err := parseTargetURL(t.URL)
	if err != nil {
		return err
	}
	host := strings.ToLower(u.Hostname())
	known := slices.ContainsFunc(teamsHostSuffixes, func(s string) bool { return strings.HasSuffix(host, s) })
	if u.Scheme != "https" || !known || (u.Port() != "" && u.Port() != "443") || !strings.Contains(u.Path, "/workflows/") {
		return invalidf("a Teams channel must use a Teams Workflows webhook URL (https://...logic.azure.com/workflows/...)")
	}
	return nil
}

func validateTelegram(t *Target) error {
	if len(t.Emails) > 0 || len(t.Headers) > 0 || t.URL != "" {
		return invalidf("a Telegram channel takes only a bot token and a chat ID")
	}
	if !telegramToken.MatchString(t.BotToken) {
		return invalidf("invalid Telegram bot token: copy it from @BotFather (123456789:AA...)")
	}
	if !telegramChat.MatchString(t.ChatID) {
		return invalidf("invalid Telegram chat ID: a number such as -1001234567890, or a channel's @username")
	}
	return nil
}

func validateDiscord(t *Target) error {
	if len(t.Emails) > 0 || len(t.Headers) > 0 {
		return invalidf("a Discord channel takes only a webhook URL")
	}
	u, err := parseTargetURL(t.URL)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || !slices.Contains(discordHosts, strings.ToLower(u.Hostname())) || u.Port() != "" ||
		!strings.HasPrefix(u.Path, "/api/webhooks/") {
		return invalidf("a Discord channel must use a Discord webhook URL (https://discord.com/api/webhooks/...)")
	}
	return nil
}

func validateNtfy(t *Target, allowPrivate bool) error {
	if len(t.Emails) > 0 || len(t.Headers) > 0 {
		return invalidf("an ntfy channel takes only a topic URL and a token")
	}
	u, err := parseSelfHostedURL(t.URL, allowPrivate)
	if err != nil {
		return err
	}
	if _, topic := ntfyEndpoint(u); !ntfyTopic.MatchString(topic) {
		return invalidf("an ntfy channel needs a topic URL such as https://ntfy.sh/my-topic")
	}
	if t.Token != "" && !appToken.MatchString(t.Token) {
		return invalidf("invalid ntfy access token")
	}
	return nil
}

// ntfyEndpoint splits a topic URL into the server URL and the topic.
func ntfyEndpoint(u *url.URL) (string, string) {
	dir, topic := path.Split(u.Path)
	base := *u
	base.Path, base.RawPath = dir, ""
	return base.String(), topic
}

func validateGotify(t *Target, allowPrivate bool) error {
	if len(t.Emails) > 0 || len(t.Headers) > 0 {
		return invalidf("a Gotify channel takes only a server URL and an application token")
	}
	if _, err := parseSelfHostedURL(t.URL, allowPrivate); err != nil {
		return err
	}
	if !appToken.MatchString(t.Token) {
		return invalidf("a Gotify channel needs an application token")
	}
	return nil
}

func validateGoogleChat(t *Target) error {
	if len(t.Emails) > 0 || len(t.Headers) > 0 {
		return invalidf("a Google Chat channel takes only a webhook URL")
	}
	u, err := parseTargetURL(t.URL)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || strings.ToLower(u.Hostname()) != "chat.googleapis.com" || u.Port() != "" ||
		!strings.HasPrefix(u.Path, "/v1/spaces/") || !strings.HasSuffix(u.Path, "/messages") {
		return invalidf("a Google Chat channel must use a space webhook URL (https://chat.googleapis.com/v1/spaces/...)")
	}
	return nil
}

// validateChatHook checks a Mattermost or Rocket.Chat incoming webhook URL.
func validateChatHook(t *Target, allowPrivate bool, name string) error {
	if len(t.Emails) > 0 || len(t.Headers) > 0 {
		return invalidf("a %s channel takes only a webhook URL", name)
	}
	u, err := parseSelfHostedURL(t.URL, allowPrivate)
	if err != nil {
		return err
	}
	if !strings.Contains(u.Path, "/hooks/") {
		return invalidf("a %s channel must use an incoming webhook URL (https://chat.example.com/hooks/...)", name)
	}
	return nil
}

// parseSelfHostedURL applies the generic webhook's rules to a server the admin runs.
func parseSelfHostedURL(raw string, allowPrivate bool) (*url.URL, error) {
	u, err := parseTargetURL(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && !(allowPrivate && u.Scheme == "http") {
		return nil, invalidf("the URL must use https")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, invalidf("the URL must not have a query or fragment")
	}
	return u, nil
}

func validateWebhook(t *Target, allowPrivate bool) error {
	if len(t.Emails) > 0 {
		return invalidf("a webhook channel takes a URL and headers")
	}
	u, err := parseTargetURL(t.URL)
	if err != nil {
		return err
	}
	if u.Scheme != "https" && !(allowPrivate && u.Scheme == "http") {
		return invalidf("the webhook URL must use https")
	}
	if len(t.Headers) > maxHeaders {
		return invalidf("at most %d webhook headers", maxHeaders)
	}
	seen := make(map[string]bool, len(t.Headers))
	for k, v := range t.Headers {
		if seen[strings.ToLower(k)] {
			return invalidf("header %q is set twice", k)
		}
		seen[strings.ToLower(k)] = true
		if !validHeaderName(k) {
			return invalidf("invalid header name %q", k)
		}
		if slices.Contains(reservedHeaders, strings.ToLower(k)) {
			return invalidf("header %q is set by the server", k)
		}
		if len(v) > maxHeaderValueLen || strings.ContainsAny(v, "\r\n\x00") {
			return invalidf("invalid value for header %q", k)
		}
	}
	return nil
}

func parseTargetURL(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > maxURLLen {
		return nil, invalidf("a URL of at most %d characters is required", maxURLLen)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, invalidf("invalid URL")
	}
	return u, nil
}

// validHeaderName accepts RFC 9110 token characters.
func validHeaderName(name string) bool {
	if name == "" || len(name) > 256 {
		return false
	}
	for _, r := range name {
		if r > 127 || !(r == '-' || r == '_' || r == '.' || r == '!' || r == '#' || r == '$' || r == '%' || r == '&' ||
			r == '\'' || r == '*' || r == '+' || r == '^' || r == '`' || r == '|' || r == '~' ||
			(r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

func (c *Channel) maskedTarget() *Target {
	if c.Target == nil {
		return nil
	}
	out := &Target{Emails: slices.Clone(c.Target.Emails), URL: maskURL(c.Target.URL),
		BotToken: maskBotToken(c.Target.BotToken), ChatID: c.Target.ChatID}
	if c.Target.Token != "" {
		out.Token = masked
	}
	if len(c.Target.Headers) > 0 {
		out.Headers = make(map[string]string, len(c.Target.Headers))
		for k, v := range c.Target.Headers {
			out.Headers[k] = maskHeaderValue(v)
		}
	}
	return out
}

// maskBotToken keeps the bot's numeric ID, which is public, and hides the secret part.
func maskBotToken(token string) string {
	if token == "" {
		return ""
	}
	if id, _, ok := strings.Cut(token, ":"); ok {
		return id + ":" + masked
	}
	return masked
}

func maskHeaderValue(v string) string {
	for _, scheme := range []string{"Basic ", "Bearer "} {
		if strings.HasPrefix(v, scheme) {
			return scheme + masked
		}
	}
	return masked
}

func maskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if (u.Path == "" || u.Path == "/") && u.RawQuery == "" {
		return u.Scheme + "://" + u.Host + u.Path
	}
	return u.Scheme + "://" + u.Host + "/" + masked
}

func (t *Target) mergeMasked(stored *Target) {
	if stored == nil {
		return
	}
	// The token only ever goes to api.telegram.org, so it is kept whatever the chat.
	if t.BotToken != "" && t.BotToken == maskBotToken(stored.BotToken) {
		t.BotToken = stored.BotToken
	}
	if t.URL == maskURL(stored.URL) {
		t.URL = stored.URL
	}
	if !sameDestination(t.URL, stored.URL) {
		return
	}
	if t.Token == masked {
		t.Token = stored.Token
	}
	for k, v := range t.Headers {
		if !strings.Contains(v, masked) {
			continue
		}
		if old, ok := stored.Headers[k]; ok {
			t.Headers[k] = old
		}
	}
}

func sameDestination(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	return errA == nil && errB == nil && strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

func (t *Target) hasMasked() bool {
	if strings.Contains(t.URL, masked) || t.Token == masked {
		return true
	}
	for _, v := range t.Headers {
		if strings.Contains(v, masked) {
			return true
		}
	}
	return false
}

func (s *channelStore) accountsSubscribedTo(ctx context.Context, t EventType) ([]string, error) {
	var rows []channelRow
	if err := s.table(ctx).Select("account_id", "event_types").Where("enabled = ?", true).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("list notification channels: %w", err)
	}
	var out []string
	for _, r := range rows {
		if slices.Contains(r.EventTypes, t) && !slices.Contains(out, r.AccountID) {
			out = append(out, r.AccountID)
		}
	}
	return out, nil
}
