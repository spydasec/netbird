package notifications

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/server/activity"
	activitystore "github.com/netbirdio/netbird/management/server/activity/store"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	nbcrypt "github.com/netbirdio/netbird/util/crypt"
)

const (
	testAccountID     = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	testAdminID       = "edafee4e-63fb-11ec-90d6-0242ac120003"
	testRegularUserID = "f4f6d672-63fb-11ec-90d6-0242ac120003"
	otherAccountID    = "9439-34653001fc3b-bf1c8084-ba50-4ce7"
)

type received struct {
	header  http.Header
	payload webhookPayload
}

type receiver struct {
	mu       sync.Mutex
	got      []received
	statuses []int
	srv      *httptest.Server
}

func newReceiver(t *testing.T) *receiver {
	r := &receiver{}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var p webhookPayload
		_ = json.NewDecoder(req.Body).Decode(&p)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.got = append(r.got, received{header: req.Header.Clone(), payload: p})
		if len(r.statuses) > 0 {
			w.WriteHeader(r.statuses[0])
			r.statuses = r.statuses[1:]
		}
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) requests() []received {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]received(nil), r.got...)
}

type fixture struct {
	st     store.Store
	events *HookedStore
	module *Module
	router *mux.Router
}

func newFixture(t *testing.T, allowPrivate bool) *fixture {
	t.Helper()
	ctx := context.Background()
	if allowPrivate {
		t.Setenv(EnvAllowPrivateTargets, "true")
	}

	st, cleanup, err := store.NewTestStoreFromSQL(ctx, "../../../server/testdata/store.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	key, err := nbcrypt.GenerateKey()
	require.NoError(t, err)
	inner, err := activitystore.NewSqlStore(ctx, t.TempDir(), key)
	require.NoError(t, err)
	t.Cleanup(func() { _ = inner.Close(ctx) })
	events := NewHookedStore(inner)

	m, err := New(Config{StoreEncryptionKey: key}, st, events, permissions.NewManager(st))
	require.NoError(t, err)
	m.Start(ctx)
	t.Cleanup(m.Stop)
	events.SetSink(m.Notify)

	router := mux.NewRouter()
	m.RegisterHTTP(router)
	return &fixture{st: st, events: events, module: m, router: router}
}

func (f *fixture) call(t *testing.T, userID, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, "/integrations/notifications"+path, &buf)
	accountID := testAccountID
	if userID == "" {
		userID, accountID = "other-admin", otherAccountID
	}
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: accountID, UserId: userID})
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *fixture) createChannel(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	rec := f.call(t, testAdminID, http.MethodPost, "/channels", body)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

func (f *fixture) save(t *testing.T, ev *activity.Event) {
	t.Helper()
	ev.AccountID, ev.Timestamp = testAccountID, time.Now().UTC()
	_, err := f.events.Save(context.Background(), ev)
	require.NoError(t, err)
}

func webhookChannel(url string, enabled bool, types ...EventType) map[string]any {
	return map[string]any{
		"type":        "webhook",
		"enabled":     enabled,
		"event_types": types,
		"target":      map[string]any{"url": url, "headers": map[string]string{"Authorization": "Bearer s3cret"}},
	}
}

func eventTypes(reqs []received) []EventType {
	out := make([]EventType, 0, len(reqs))
	for _, r := range reqs {
		out = append(out, r.payload.Type)
	}
	return out
}

func TestDelivery_SubscribedEventsReachTheWebhook(t *testing.T) {
	f := newFixture(t, true)
	rcv := newReceiver(t)
	f.createChannel(t, webhookChannel(rcv.srv.URL, true, EventPeerAdd, EventPeerPendingApproval))

	f.save(t, &activity.Event{Activity: activity.UserJoined, TargetID: testAdminID})
	f.save(t, &activity.Event{
		Activity: activity.PeerAddedWithSetupKey, TargetID: "peer-1", InitiatorID: "setup-key-1",
		Meta: map[string]any{
			"name": "laptop", "ip": "100.64.0.9", "pending_approval": true,
			"serial_number": "SN123", "location_connection_ip": "203.0.113.7",
		},
	})

	require.Eventually(t, func() bool { return len(rcv.requests()) == 2 }, 5*time.Second, 10*time.Millisecond)
	reqs := rcv.requests()
	assert.ElementsMatch(t, []EventType{EventPeerAdd, EventPeerPendingApproval}, eventTypes(reqs),
		"a pending peer raises both events, and the unsubscribed user join raises none")
	r := reqs[0]
	assert.Equal(t, "Bearer s3cret", r.header.Get("Authorization"), "the channel's headers are sent")
	assert.Equal(t, testAccountID, r.payload.AccountID)
	assert.Equal(t, "laptop", r.payload.Meta["name"])
	assert.NotContains(t, r.payload.Meta, "serial_number", "only listed meta leaves the server")
	assert.NotContains(t, r.payload.Meta, "location_connection_ip")
	assert.Nil(t, r.payload.Initiator, "a setup key is not reported as the initiating user")

	time.Sleep(100 * time.Millisecond)
	assert.Len(t, rcv.requests(), 2, "no other event was delivered")
}

func TestNotificationDetails_Labels(t *testing.T) {
	svc := &notification{
		eventType: EventServiceUserCreate, targetID: "svc-1",
		target:    &person{ID: "svc-1"},
		initiator: &person{ID: "u1", Email: "admin@example.com"},
		meta:      map[string]any{"name": "ci-bot"},
	}
	assert.Equal(t, [][2]string{{"Service user", "ci-bot"}, {"By", "admin@example.com"}}, svc.details(),
		"a service user is labelled as one, without its raw ID")

	svc.meta = map[string]any{}
	assert.Equal(t, "svc-1", svc.details()[0][1], "a service user without a name falls back to its ID")

	peer := &notification{
		eventType: EventPeerAdd,
		meta:      map[string]any{"name": "laptop", "ip": "100.64.0.9", "setup_key_name": "office"},
	}
	assert.Equal(t, [][2]string{{"Peer", "laptop"}, {"Address", "100.64.0.9"}, {"Setup key", "office"}}, peer.details(),
		"a peer added with a setup key names the key, not a By line")

	down := &notification{eventType: EventRoutingPeerDisconnect, meta: map[string]any{"name": "gw", "last_seen": "2026-12-09T05:58:48Z"}}
	assert.Equal(t, [2]string{"Last seen", "Wed, 09 Dec 2026 05:58:48 UTC"}, down.details()[1],
		"last seen reads like the email's Time line")
}

func TestDelivery_DisabledChannelGetsNothing(t *testing.T) {
	f := newFixture(t, true)
	rcv := newReceiver(t)
	f.createChannel(t, webhookChannel(rcv.srv.URL, false, EventUserJoin))

	f.save(t, &activity.Event{Activity: activity.UserJoined, TargetID: testAdminID})
	time.Sleep(200 * time.Millisecond)
	assert.Empty(t, rcv.requests())
}

func TestDelivery_RetriesTransientFailuresOnly(t *testing.T) {
	saved, savedPause := retryDelays, failurePause
	retryDelays, failurePause = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond}, 10*time.Millisecond
	t.Cleanup(func() { retryDelays, failurePause = saved, savedPause })

	f := newFixture(t, true)
	rcv := newReceiver(t)
	rcv.statuses = []int{http.StatusServiceUnavailable, http.StatusBadGateway}
	f.createChannel(t, webhookChannel(rcv.srv.URL, true, EventUserJoin, EventServiceUserCreate))

	f.save(t, &activity.Event{Activity: activity.UserJoined, TargetID: testAdminID})
	require.Eventually(t, func() bool { return len(rcv.requests()) == 3 }, 5*time.Second, 10*time.Millisecond,
		"two 5xx answers are retried until the third attempt succeeds")

	rcv.mu.Lock()
	rcv.statuses = []int{http.StatusBadRequest}
	rcv.mu.Unlock()
	f.save(t, &activity.Event{Activity: activity.ServiceUserCreated, TargetID: "svc-1"})
	require.Eventually(t, func() bool { return len(rcv.requests()) == 4 }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	assert.Len(t, rcv.requests(), 4, "a 4xx answer is not retried")
}

func TestDelivery_DropsDuplicateEvents(t *testing.T) {
	f := newFixture(t, true)
	rcv := newReceiver(t)
	f.createChannel(t, webhookChannel(rcv.srv.URL, true, EventUserJoin))

	// An invite redemption records the same user join twice.
	f.save(t, &activity.Event{Activity: activity.UserJoined, TargetID: testAdminID})
	f.save(t, &activity.Event{Activity: activity.UserJoined, TargetID: testAdminID})
	require.Eventually(t, func() bool { return len(rcv.requests()) == 1 }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	assert.Len(t, rcv.requests(), 1)
}

func TestAPI_MaskedSecretsRoundTrip(t *testing.T) {
	f := newFixture(t, true)
	rcv := newReceiver(t)
	created := f.createChannel(t, webhookChannel(rcv.srv.URL, false, EventUserJoin))
	id := created["id"].(string)
	headers := created["target"].(map[string]any)["headers"].(map[string]any)
	assert.Equal(t, "Bearer ****", headers["Authorization"], "the value is masked but keeps its scheme")

	created["enabled"] = true
	rec := f.call(t, testAdminID, http.MethodPut, "/channels/"+id, created)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	f.save(t, &activity.Event{Activity: activity.UserJoined, TargetID: testAdminID})
	require.Eventually(t, func() bool { return len(rcv.requests()) == 1 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, "Bearer s3cret", rcv.requests()[0].header.Get("Authorization"), "the stored secret survived the update")

	created["target"].(map[string]any)["headers"].(map[string]any)["X-New"] = "****"
	rec = f.call(t, testAdminID, http.MethodPut, "/channels/"+id, created)
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, "a mask with no stored secret behind it is refused: %s", rec.Body.String())
}

func TestAPI_SlackURLIsMasked(t *testing.T) {
	f := newFixture(t, false)
	created := f.createChannel(t, map[string]any{
		"type": "slack", "enabled": true, "event_types": []string{"user.join"},
		"target": map[string]any{"url": "https://hooks.slack.com/services/T0/B0/secret"},
	})
	assert.Equal(t, "https://hooks.slack.com/****", created["target"].(map[string]any)["url"])

	ch, err := f.module.channels.get(context.Background(), testAccountID, created["id"].(string))
	require.NoError(t, err)
	assert.Equal(t, "https://hooks.slack.com/services/T0/B0/secret", ch.Target.URL, "the full URL is stored")
}

func TestAPI_Validation(t *testing.T) {
	f := newFixture(t, false)
	for name, body := range map[string]map[string]any{
		"slack to another host": {"type": "slack", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://attacker.example/services/x"}},
		"discord to another host": {"type": "discord", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://discord.com.attacker.example/api/webhooks/1/x"}},
		"discord outside the webhook API": {"type": "discord", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://discord.com/oauth2/authorize"}},
		"discord over http": {"type": "discord", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "http://discord.com/api/webhooks/1/x"}},
		"teams to another host": {"type": "teams", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://logic.azure.com.attacker.example/workflows/x"}},
		"teams outside workflows": {"type": "teams", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://prod-1.westus.logic.azure.com/other"}},
		"teams on another port": {"type": "teams", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://prod-1.westus.logic.azure.com:8443/workflows/x"}},
		"telegram bad token": {"type": "telegram", "enabled": true, "event_types": []string{},
			"target": map[string]any{"bot_token": "not-a-token", "chat_id": "-100123"}},
		"telegram bad chat": {"type": "telegram", "enabled": true, "event_types": []string{},
			"target": map[string]any{"bot_token": testBotToken, "chat_id": "../etc"}},
		"telegram with a url": {"type": "telegram", "enabled": true, "event_types": []string{},
			"target": map[string]any{"bot_token": testBotToken, "chat_id": "-100123", "url": "https://evil.example"}},
		"ntfy without a topic": {"type": "ntfy", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://ntfy.sh/"}},
		"ntfy over http": {"type": "ntfy", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "http://ntfy.sh/alerts"}},
		"ntfy with a query": {"type": "ntfy", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://ntfy.sh/alerts?x=1"}},
		"ntfy bad token": {"type": "ntfy", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://ntfy.sh/alerts", "token": "a\r\nb"}},
		"gotify without a token": {"type": "gotify", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://gotify.example.com"}},
		"google chat to another host": {"type": "google_chat", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://chat.googleapis.com.attacker.example/v1/spaces/x/messages"}},
		"google chat outside spaces": {"type": "google_chat", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://chat.googleapis.com/v1/users/x"}},
		"mattermost outside hooks": {"type": "mattermost", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://chat.example.com/api/v4/posts"}},
		"rocketchat over http": {"type": "rocketchat", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "http://chat.example.com/hooks/a/b"}},
		"token on a slack channel": {"type": "slack", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://hooks.slack.com/services/x", "token": "abc"}},
		"bot token on a webhook": {"type": "webhook", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://hooks.example.com/x", "bot_token": testBotToken}},
		"plain http webhook": {"type": "webhook", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "http://hooks.example.com/x"}},
		"reserved header": {"type": "webhook", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://hooks.example.com/x", "headers": map[string]string{"Host": "internal"}}},
		"duplicate header": {"type": "webhook", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://hooks.example.com/x", "headers": map[string]string{"X-A": "1", "x-a": "2"}}},
		"header injection": {"type": "webhook", "enabled": true, "event_types": []string{},
			"target": map[string]any{"url": "https://hooks.example.com/x", "headers": map[string]string{"X-A": "a\r\nX-B: b"}}},
		"bad email": {"type": "email", "enabled": true, "event_types": []string{},
			"target": map[string]any{"emails": []string{"Eve <eve@example.com>"}}},
		"unknown event": {"type": "email", "enabled": false, "event_types": []string{"peer.explode"}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.call(t, testAdminID, http.MethodPost, "/channels", body)
			assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
		})
	}

	// The dashboard creates unconfigured channels subscribed to every type it knows,
	// including cloud-only ones this server drops.
	created := f.createChannel(t, map[string]any{"type": "webhook", "enabled": false,
		"event_types": []string{"user.join", "idp.sync.token.expire", "edr.sync.token.expire"}})
	assert.Equal(t, []any{"user.join"}, created["event_types"])

	// Removing the last recipient of an enabled channel clears its target.
	created = f.createChannel(t, map[string]any{"type": "slack", "enabled": true, "event_types": []string{"user.join"}})
	assert.Nil(t, created["target"])
}

func TestAPI_Authorization(t *testing.T) {
	f := newFixture(t, true)
	created := f.createChannel(t, webhookChannel("https://hooks.example.com/x", false, EventUserJoin))
	id := created["id"].(string)

	rec := f.call(t, testRegularUserID, http.MethodGet, "/channels", nil)
	assert.Equal(t, http.StatusForbidden, rec.Code, "a regular user cannot read channels")
	rec = f.call(t, testRegularUserID, http.MethodPost, "/channels", webhookChannel("https://hooks.example.com/y", false))
	assert.Equal(t, http.StatusForbidden, rec.Code, "or create them")

	// Another account's admin: the account-scoped lookup cannot see this channel.
	require.NoError(t, f.st.SaveUser(context.Background(), &types.User{Id: "other-admin", AccountID: otherAccountID, Role: types.UserRoleAdmin}))
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		rec = f.call(t, "", method, "/channels/"+id, nil)
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s of another account's channel", method)
	}

	rec = f.call(t, testAdminID, http.MethodDelete, "/channels/"+id, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
	rec = f.call(t, testAdminID, http.MethodGet, "/channels/"+id, nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestHookedStore_KeepsDB(t *testing.T) {
	f := newFixture(t, true)
	assert.NotNil(t, f.events.DB(), "modules that keep tables in the event store still find its database")
}

func mustKey(t *testing.T) string {
	t.Helper()
	key, err := nbcrypt.GenerateKey()
	require.NoError(t, err)
	return key
}

func TestAPI_SecretsStayWithTheirDestination(t *testing.T) {
	f := newFixture(t, true)
	a, b := newReceiver(t), newReceiver(t)
	created := f.createChannel(t, webhookChannel(a.srv.URL+"/hook", true, EventUserJoin))
	id := created["id"].(string)

	moved := cloneMap(created)
	moved["target"].(map[string]any)["url"] = b.srv.URL + "/hook"
	rec := f.call(t, testAdminID, http.MethodPut, "/channels/"+id, moved)
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, "a masked secret does not follow a new URL: %s", rec.Body.String())

	rec = f.call(t, testAdminID, http.MethodPut, "/channels/"+id, created)
	require.Equal(t, http.StatusOK, rec.Code, "saving the channel as shown keeps it working: %s", rec.Body.String())
	f.save(t, &activity.Event{Activity: activity.UserJoined, TargetID: testAdminID})
	require.Eventually(t, func() bool { return len(a.requests()) == 1 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, "Bearer s3cret", a.requests()[0].header.Get("Authorization"))
	assert.Empty(t, b.requests())
}

func TestAPI_WebhookURLIsMasked(t *testing.T) {
	f := newFixture(t, false)
	created := f.createChannel(t, map[string]any{
		"type": "webhook", "enabled": false, "event_types": []string{"user.join"},
		"target": map[string]any{"url": "https://hooks.example.com/x?token=SECRET"},
	})
	assert.Equal(t, "https://hooks.example.com/****", created["target"].(map[string]any)["url"])

	rec := f.call(t, testAdminID, http.MethodPut, "/channels/"+created["id"].(string), created)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	ch, err := f.module.channels.get(context.Background(), testAccountID, created["id"].(string))
	require.NoError(t, err)
	assert.Equal(t, "https://hooks.example.com/x?token=SECRET", ch.Target.URL, "the masked URL sent back keeps the stored one")

	other := cloneMap(created)
	other["target"].(map[string]any)["url"] = "https://evil.example.com/****"
	rec = f.call(t, testAdminID, http.MethodPut, "/channels/"+created["id"].(string), other)
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, "a mask on another host restores nothing")
}

func TestDelivery_SlowChannelDoesNotBlockOthers(t *testing.T) {
	f := newFixture(t, true)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(func() { close(release); slow.Close() })
	fast := newReceiver(t)
	f.createChannel(t, webhookChannel(slow.URL, true, EventUserJoin))
	f.createChannel(t, webhookChannel(fast.srv.URL, true, EventUserJoin))

	for i := range 8 {
		f.save(t, &activity.Event{Activity: activity.UserJoined, TargetID: fmt.Sprintf("user-%d", i)})
	}
	require.Eventually(t, func() bool { return len(fast.requests()) == 8 }, 3*time.Second, 10*time.Millisecond,
		"the healthy channel gets every event while the other hangs")
}

func TestDelivery_RetryStopsWhenChannelIsDeleted(t *testing.T) {
	saved, savedPause := retryDelays, failurePause
	retryDelays, failurePause = []time.Duration{300 * time.Millisecond}, 10*time.Millisecond
	t.Cleanup(func() { retryDelays, failurePause = saved, savedPause })

	f := newFixture(t, true)
	rcv := newReceiver(t)
	rcv.statuses = []int{http.StatusServiceUnavailable}
	created := f.createChannel(t, webhookChannel(rcv.srv.URL, true, EventUserJoin))
	f.save(t, &activity.Event{Activity: activity.UserJoined, TargetID: testAdminID})
	require.Eventually(t, func() bool { return len(rcv.requests()) == 1 }, 5*time.Second, 10*time.Millisecond)

	rec := f.call(t, testAdminID, http.MethodDelete, "/channels/"+created["id"].(string), nil)
	require.Equal(t, http.StatusOK, rec.Code)
	time.Sleep(600 * time.Millisecond)
	assert.Len(t, rcv.requests(), 1, "the retry was dropped with its channel")
}

func TestDeliver_RefusesStoredHTTPWithoutOptIn(t *testing.T) {
	f := newFixture(t, false)
	err := f.module.deliver(context.Background(), &delivery{
		channel: &Channel{Type: ChannelWebhook, Target: &Target{URL: "http://hooks.example.com/x"}},
		n:       &notification{eventType: EventUserJoin},
	})
	var permanent permanentError
	assert.True(t, errors.As(err, &permanent), "an http URL saved while private targets were allowed is not used: %v", err)
}

func cloneMap(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func TestAPI_DiscordURLIsMasked(t *testing.T) {
	f := newFixture(t, false)
	created := f.createChannel(t, map[string]any{
		"type": "discord", "enabled": true, "event_types": []string{"user.join"},
		"target": map[string]any{"url": "https://discord.com/api/webhooks/123/secret"},
	})
	assert.Equal(t, "discord", created["type"])
	assert.Equal(t, "https://discord.com/****", created["target"].(map[string]any)["url"])

	ch, err := f.module.channels.get(context.Background(), testAccountID, created["id"].(string))
	require.NoError(t, err)
	assert.Equal(t, "https://discord.com/api/webhooks/123/secret", ch.Target.URL, "the full URL is stored")
}

const testBotToken = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawZ"

func TestAPI_TeamsURLIsMasked(t *testing.T) {
	f := newFixture(t, false)
	url := "https://prod-27.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sig=secret"
	created := f.createChannel(t, map[string]any{
		"type": "teams", "enabled": true, "event_types": []string{"user.join"},
		"target": map[string]any{"url": url},
	})
	assert.Equal(t, "https://prod-27.westus.logic.azure.com:443/****", created["target"].(map[string]any)["url"],
		"the signature in the query is hidden")

	ch, err := f.module.channels.get(context.Background(), testAccountID, created["id"].(string))
	require.NoError(t, err)
	assert.Equal(t, url, ch.Target.URL, "the full URL is stored")
}

func TestAPI_TelegramTokenIsMasked(t *testing.T) {
	f := newFixture(t, false)
	created := f.createChannel(t, map[string]any{
		"type": "telegram", "enabled": true, "event_types": []string{"user.join"},
		"target": map[string]any{"bot_token": testBotToken, "chat_id": "-100123"},
	})
	target := created["target"].(map[string]any)
	assert.Equal(t, "123456789:****", target["bot_token"], "only the public bot ID is shown")
	assert.Equal(t, "-100123", target["chat_id"])

	// Saving the masked token back, with a new chat, keeps the stored token.
	rec := f.call(t, testAdminID, http.MethodPut, "/channels/"+created["id"].(string), map[string]any{
		"type": "telegram", "enabled": true, "event_types": []string{"user.join"},
		"target": map[string]any{"bot_token": "123456789:****", "chat_id": "-100456"},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	ch, err := f.module.channels.get(context.Background(), testAccountID, created["id"].(string))
	require.NoError(t, err)
	assert.Equal(t, testBotToken, ch.Target.BotToken, "the masked token keeps the stored one")
	assert.Equal(t, "-100456", ch.Target.ChatID)
}

func TestDelivery_Telegram(t *testing.T) {
	f := newFixture(t, true)
	var got struct {
		path string
		body map[string]any
	}
	done := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.path = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&got.body)
		done <- struct{}{}
	}))
	t.Cleanup(srv.Close)
	prev := telegramAPI
	telegramAPI = srv.URL
	t.Cleanup(func() { telegramAPI = prev })

	f.createChannel(t, map[string]any{
		"type": "telegram", "enabled": true, "event_types": []string{"peer.add"},
		"target": map[string]any{"bot_token": testBotToken, "chat_id": "-100123"},
	})
	f.save(t, &activity.Event{Activity: activity.PeerAddedWithSetupKey, TargetID: "peer-1", Meta: map[string]any{"name": "laptop"}})

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the Telegram API was not called")
	}
	assert.Equal(t, "/bot"+testBotToken+"/sendMessage", got.path, "the message goes to the bot's sendMessage method")
	assert.Equal(t, "-100123", got.body["chat_id"])
	assert.Contains(t, got.body["text"], "<code>laptop</code>")
}

func TestAPI_TokenIsMaskedAndKeptForTheSameServer(t *testing.T) {
	f := newFixture(t, false)
	created := f.createChannel(t, map[string]any{
		"type": "gotify", "enabled": true, "event_types": []string{"user.join"},
		"target": map[string]any{"url": "https://gotify.example.com", "token": "AsecretToken1"},
	})
	id := created["id"].(string)
	target := created["target"].(map[string]any)
	assert.Equal(t, "****", target["token"], "the token is hidden")
	assert.Equal(t, "https://gotify.example.com", target["url"])

	update := func(url string) *httptest.ResponseRecorder {
		return f.call(t, testAdminID, http.MethodPut, "/channels/"+id, map[string]any{
			"type": "gotify", "enabled": true, "event_types": []string{"user.join"},
			"target": map[string]any{"url": url, "token": "****"},
		})
	}
	rec := update("https://gotify.example.com/")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	ch, err := f.module.channels.get(context.Background(), testAccountID, id)
	require.NoError(t, err)
	assert.Equal(t, "AsecretToken1", ch.Target.Token, "the masked token keeps the stored one on the same server")

	rec = update("https://attacker.example")
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, "the stored token is not sent to a new server")
}

func TestDelivery_SelfHosted(t *testing.T) {
	type request struct {
		path   string
		header http.Header
		body   map[string]any
	}
	for _, tc := range []struct {
		typ    string
		path   string
		target func(base string) map[string]any
		check  func(t *testing.T, r request)
	}{
		{
			typ: "ntfy", path: "/",
			target: func(base string) map[string]any { return map[string]any{"url": base + "/alerts", "token": "tk_abc"} },
			check: func(t *testing.T, r request) {
				assert.Equal(t, "Bearer tk_abc", r.header.Get("Authorization"))
				assert.Equal(t, "alerts", r.body["topic"])
				assert.Equal(t, "Peer added", r.body["title"])
				assert.Contains(t, r.body["message"], "Peer: laptop")
			},
		},
		{
			typ: "gotify", path: "/message",
			target: func(base string) map[string]any { return map[string]any{"url": base, "token": "Aapp"} },
			check: func(t *testing.T, r request) {
				assert.Equal(t, "Aapp", r.header.Get("X-Gotify-Key"))
				assert.Equal(t, "Peer added", r.body["title"])
			},
		},
		{
			typ: "mattermost", path: "/hooks/xyz",
			target: func(base string) map[string]any { return map[string]any{"url": base + "/hooks/xyz"} },
			check: func(t *testing.T, r request) {
				assert.Equal(t, "**Peer added**\nPeer: `laptop`", r.body["text"])
			},
		},
		{
			typ: "rocketchat", path: "/hooks/a/b",
			target: func(base string) map[string]any { return map[string]any{"url": base + "/hooks/a/b"} },
			check: func(t *testing.T, r request) {
				assert.Equal(t, "*Peer added*\nPeer: `laptop`", r.body["text"])
			},
		},
	} {
		t.Run(tc.typ, func(t *testing.T) {
			f := newFixture(t, true)
			got := make(chan request, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req := request{path: r.URL.Path, header: r.Header.Clone()}
				_ = json.NewDecoder(r.Body).Decode(&req.body)
				got <- req
			}))
			t.Cleanup(srv.Close)

			f.createChannel(t, map[string]any{
				"type": tc.typ, "enabled": true, "event_types": []string{"peer.add"}, "target": tc.target(srv.URL),
			})
			f.save(t, &activity.Event{Activity: activity.PeerAddedWithSetupKey, TargetID: "peer-1", Meta: map[string]any{"name": "laptop"}})

			select {
			case r := <-got:
				assert.Equal(t, tc.path, r.path)
				tc.check(t, r)
			case <-time.After(5 * time.Second):
				t.Fatal("the server was not called")
			}
		})
	}
}
