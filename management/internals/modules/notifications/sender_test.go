package notifications

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPublicAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8":         true,
		"2606:4700::1111": true,
		"127.0.0.1":       false,
		"10.1.2.3":        false,
		"192.168.1.1":     false,
		"169.254.169.254": false, // cloud metadata
		"100.64.0.5":      false, // NetBird overlay
		"0.0.0.0":         false,
		"::1":             false,
		"fd00::1":         false,
		"fe80::1":         false,
		"::ffff:10.0.0.1": false, // v4-mapped private
		"64:ff9b::a00:1":  false, // NAT64 to 10.0.0.1
		"224.0.0.1":       false,
		"255.255.255.255": false,
		"198.18.0.1":      false,
	} {
		assert.Equal(t, want, publicAddr(netip.MustParseAddr(addr)), addr)
	}
}

func TestHTTPClient_RefusesPrivateDestinations(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	for _, url := range []string{srv.URL, fmt.Sprintf("http://localhost:%d", port)} {
		err := postJSON(context.Background(), newHTTPClient(false), url, nil, map[string]string{})
		require.Error(t, err)
		assert.True(t, errors.Is(err, errPrivateTarget), "refused for its address: %v", err)
		var permanent permanentError
		assert.True(t, errors.As(err, &permanent), "a refused address is not retried")
	}
	assert.Zero(t, hits.Load(), "nothing reached the private server")

	require.NoError(t, postJSON(context.Background(), newHTTPClient(true), srv.URL, nil, map[string]string{}),
		"allowed when private targets are enabled")
	assert.Equal(t, int32(1), hits.Load())
}

func TestHTTPClient_DoesNotFollowRedirects(t *testing.T) {
	var inner atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { inner.Add(1) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()

	err := postJSON(context.Background(), newHTTPClient(true), redirect.URL, nil, map[string]string{})
	assert.Error(t, err, "a redirect is not a delivery")
	assert.Zero(t, inner.Load(), "the redirect target was not contacted")
}

func TestSlackBody_EscapesAccountValues(t *testing.T) {
	n := &notification{eventType: EventPeerAdd, meta: map[string]any{"name": "<!channel> <https://evil|click>"}}
	text := n.slackBody()["text"].(string)
	assert.NotContains(t, text, "<!channel>", "a peer name cannot mention the channel")
	assert.NotContains(t, text, "<https://evil", "or inject a link")
	assert.Contains(t, text, "&lt;!channel&gt;")
}

func TestPostJSON_ErrorOmitsURL(t *testing.T) {
	err := postJSON(context.Background(), newHTTPClient(true), "http://127.0.0.1:1/services/T0/B0/SECRETTOKEN", nil, map[string]string{})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "SECRETTOKEN")
	assert.Contains(t, err.Error(), "127.0.0.1:1", "the host is kept for context")
}

func TestDiscordBody_EscapesAccountValues(t *testing.T) {
	n := &notification{eventType: EventPeerAdd, meta: map[string]any{"name": "@everyone **bold** [click](https://evil)"}}
	body := n.discordBody()
	content := body["content"].(string)
	assert.True(t, strings.HasPrefix(content, "**Peer added**"), "the event title is bold")
	assert.NotContains(t, content, "[click](", "a peer name cannot inject a link")
	assert.Contains(t, content, `\*\*bold\*\*`, "a peer name cannot format the message")
	assert.Equal(t, map[string]any{"parse": []string{}}, body["allowed_mentions"], "no mention in a message pings anyone")

	long := &notification{eventType: EventPeerAdd, meta: map[string]any{"name": strings.Repeat("x", 3000)}}
	assert.LessOrEqual(t, len([]rune(long.discordBody()["content"].(string))), discordMaxContent, "content fits Discord's limit")
}

func TestTeamsBody_EscapesAccountValues(t *testing.T) {
	n := &notification{eventType: EventPeerAdd, meta: map[string]any{"name": "**bold** [click](https://evil)\nInjected: line"}}
	card := n.teamsBody()["attachments"].([]map[string]any)[0]["content"].(map[string]any)
	body := card["body"].([]map[string]any)
	assert.Equal(t, "Peer added", body[0]["text"], "the event is the card's heading")
	facts := body[1]["facts"].([]map[string]string)
	assert.Equal(t, "Peer", facts[0]["title"])
	value := facts[0]["value"]
	assert.NotContains(t, value, "[click](", "a peer name cannot inject a link")
	assert.NotContains(t, value, "\n", "a peer name cannot add a line")
	assert.Contains(t, value, `\*\*bold\*\*`, "a peer name cannot format the card")
}

func TestTelegramBody_EscapesAccountValues(t *testing.T) {
	n := &notification{eventType: EventPeerAdd, meta: map[string]any{"name": `@admin <a href="https://evil">x</a> #tag`}}
	body := n.telegramBody("-100123")
	text := body["text"].(string)
	assert.Equal(t, "-100123", body["chat_id"])
	assert.Equal(t, "HTML", body["parse_mode"])
	assert.True(t, strings.HasPrefix(text, "<b>Peer added</b>"))
	assert.NotContains(t, text, "<a href", "a peer name cannot inject a link")
	assert.Contains(t, text, "<code>@admin &lt;a href=&#34;https://evil&#34;&gt;x&lt;/a&gt; #tag</code>",
		"values are escaped and wrapped in code, so mentions and hashtags stay inert")
}

func TestGoogleChatBody_EscapesAccountValues(t *testing.T) {
	n := &notification{eventType: EventPeerAdd, meta: map[string]any{"name": `<a href="https://evil">x</a> <users/all>`}}
	body := n.googleChatBody()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "<users/all>", "a peer name cannot mention everyone")
	assert.NotContains(t, string(raw), "<a href", "a peer name cannot inject a link")
	card := body["cardsV2"].([]map[string]any)[0]["card"].(map[string]any)
	assert.Equal(t, "Peer added", card["header"].(map[string]any)["title"])
}

func TestChatHookBody_KeepsValuesInert(t *testing.T) {
	n := &notification{eventType: EventPeerAdd, meta: map[string]any{"name": "x` @channel\n**bold**"}}
	text := n.chatHookBody("**")["text"].(string)
	assert.Equal(t, "**Peer added**\nPeer: `x' @\u200bchannel **bold**`", text,
		"the value stays in one code span and the mention is broken")
}
