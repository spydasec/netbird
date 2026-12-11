package notifications

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
