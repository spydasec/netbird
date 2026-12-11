package notifications

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	neturl "net/url"
	"strings"
	"syscall"
	"time"
)

const (
	sendTimeout     = 10 * time.Second
	maxResponseRead = 64 << 10
)

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("::/96"),     // IPv4-compatible
	netip.MustParsePrefix("fec0::/10"), // site-local
	netip.MustParsePrefix("2002::/16"), // 6to4
	netip.MustParsePrefix("2001::/32"), // Teredo
	netip.MustParsePrefix("100::/64"),  // discard
}

var errPrivateTarget = errors.New("destination is not a public address")

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func newHTTPClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{Timeout: sendTimeout}
	if !allowPrivate {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !publicAddr(ap.Addr()) {
				return fmt.Errorf("%w: %s", errPrivateTarget, address)
			}
			return nil
		}
	}
	return &http.Client{
		Timeout: sendTimeout,
		Transport: &http.Transport{
			// A proxy would make the dial check see the proxy, not the destination.
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   sendTimeout,
			ResponseHeaderTimeout: sendTimeout,
			MaxIdleConns:          10,
			IdleConnTimeout:       90 * time.Second,
		},
		// A redirect could leave the host the admin configured.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

func postJSON(ctx context.Context, client *http.Client, url string, headers map[string]string, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return permanentError{fmt.Errorf("encode payload: %w", err)}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return permanentError{fmt.Errorf("build request: %w", err)}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NetBird-Notifications/1")

	resp, err := client.Do(req)
	if err != nil {
		var urlErr *neturl.Error
		if errors.As(err, &urlErr) {
			err = fmt.Errorf("post to %s: %w", req.URL.Host, urlErr.Err)
		}
		if errors.Is(err, errPrivateTarget) {
			return permanentError{err}
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseRead))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return fmt.Errorf("endpoint answered %s", resp.Status)
	default:
		return permanentError{fmt.Errorf("endpoint answered %s", resp.Status)}
	}
}

type webhookPayload struct {
	ID          string         `json:"id"`
	Type        EventType      `json:"type"`
	Description string         `json:"description"`
	Timestamp   time.Time      `json:"timestamp"`
	AccountID   string         `json:"account_id"`
	Initiator   *person        `json:"initiator,omitempty"`
	TargetID    string         `json:"target_id,omitempty"`
	Meta        map[string]any `json:"meta,omitempty"`
}

type person struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}

func (n *notification) webhookBody() webhookPayload {
	return webhookPayload{
		ID:          n.id,
		Type:        n.eventType,
		Description: n.eventType.Description(),
		Timestamp:   n.timestamp,
		AccountID:   n.accountID,
		Initiator:   n.initiator,
		TargetID:    n.targetID,
		Meta:        n.meta,
	}
}

func (n *notification) slackBody() map[string]any {
	var b strings.Builder
	b.WriteString("*" + slackEscape(n.eventType.Description()) + "*")
	for _, line := range n.details() {
		b.WriteString("\n" + slackEscape(line[0]) + ": " + slackEscape(line[1]))
	}
	return map[string]any{"text": b.String()}
}

// discordMaxContent is Discord's limit on a message's content.
const discordMaxContent = 2000

// discordBody escapes Markdown in account values and allows no mentions, so a peer
// named "@everyone" cannot ping the server.
func (n *notification) discordBody() map[string]any {
	var b strings.Builder
	b.WriteString("**" + discordEscape(n.eventType.Description()) + "**")
	for _, line := range n.details() {
		b.WriteString("\n" + discordEscape(line[0]) + ": " + discordEscape(line[1]))
	}
	content := b.String()
	if r := []rune(content); len(r) > discordMaxContent {
		content = string(r[:discordMaxContent-1]) + "…"
	}
	return map[string]any{
		"content":          content,
		"allowed_mentions": map[string]any{"parse": []string{}},
	}
}

func discordEscape(s string) string {
	return strings.NewReplacer(
		"\\", "\\\\", "*", "\\*", "_", "\\_", "~", "\\~", "`", "\\`", "|", "\\|",
		">", "\\>", "#", "\\#", "[", "\\[", "]", "\\]", "<", "\\<",
	).Replace(s)
}

// teamsBody is an Adaptive Card for a Teams Workflows "post to a channel" webhook.
func (n *notification) teamsBody() map[string]any {
	facts := make([]map[string]string, 0)
	for _, line := range n.details() {
		facts = append(facts, map[string]string{"title": teamsEscape(line[0]), "value": teamsEscape(line[1])})
	}
	body := []map[string]any{{
		"type": "TextBlock", "text": teamsEscape(n.eventType.Description()),
		"weight": "Bolder", "size": "Medium", "wrap": true,
	}}
	if len(facts) > 0 {
		body = append(body, map[string]any{"type": "FactSet", "facts": facts})
	}
	return map[string]any{
		"type": "message",
		"attachments": []map[string]any{{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard",
				"version": "1.4",
				"body":    body,
			},
		}},
	}
}

// teamsEscape stops account values from adding Markdown formatting or links to a card.
func teamsEscape(s string) string {
	return strings.NewReplacer(
		"\\", "\\\\", "*", "\\*", "_", "\\_", "~", "\\~", "`", "\\`", "[", "\\[", "]", "\\]",
		"(", "\\(", ")", "\\)", "#", "\\#", ">", "\\>", "\n", " ", "\r", " ",
	).Replace(s)
}

// telegramAPI is a variable so tests can point the client at a local server.
var telegramAPI = "https://api.telegram.org"

// telegramBody renders values as code, so a peer named "@admin" or "#tag" mentions
// and links nothing.
func (n *notification) telegramBody(chatID string) map[string]any {
	var b strings.Builder
	b.WriteString("<b>" + html.EscapeString(n.eventType.Description()) + "</b>")
	for _, line := range n.details() {
		b.WriteString("\n" + html.EscapeString(line[0]) + ": <code>" + html.EscapeString(line[1]) + "</code>")
	}
	return map[string]any{
		"chat_id":                  chatID,
		"text":                     b.String(),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
}

func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// plainText renders a notification for ntfy and Gotify, which show text as is.
func (n *notification) plainText() string {
	lines := make([]string, 0)
	for _, line := range n.details() {
		lines = append(lines, line[0]+": "+line[1])
	}
	if len(lines) == 0 {
		return n.eventType.Description()
	}
	return strings.Join(lines, "\n")
}

func (n *notification) ntfyBody(topic string) map[string]any {
	return map[string]any{"topic": topic, "title": n.eventType.Description(), "message": n.plainText()}
}

func (n *notification) gotifyBody() map[string]any {
	return map[string]any{"title": n.eventType.Description(), "message": n.plainText(), "priority": 5}
}

func (n *notification) googleChatBody() map[string]any {
	card := map[string]any{"header": map[string]any{"title": n.eventType.Description()}}
	widgets := make([]map[string]any, 0)
	for _, line := range n.details() {
		widgets = append(widgets, map[string]any{"decoratedText": map[string]any{
			"topLabel": line[0], "text": html.EscapeString(line[1]),
		}})
	}
	if len(widgets) > 0 {
		card["sections"] = []map[string]any{{"widgets": widgets}}
	}
	return map[string]any{
		"text":    n.eventType.Description(),
		"cardsV2": []map[string]any{{"cardId": "netbird", "card": card}},
	}
}

func (n *notification) chatHookBody(bold string) map[string]any {
	var b strings.Builder
	b.WriteString(bold + n.eventType.Description() + bold)
	for _, line := range n.details() {
		b.WriteString("\n" + line[0] + ": `" + chatCode(line[1]) + "`")
	}
	return map[string]any{"text": b.String()}
}

func chatCode(s string) string {
	return strings.NewReplacer("`", "'", "\n", " ", "\r", " ", "@", "@\u200b").Replace(s)
}
