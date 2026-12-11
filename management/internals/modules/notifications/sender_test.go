package notifications

import (
	"context"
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
