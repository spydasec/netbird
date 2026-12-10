package sshrecording

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/ssh/server/recording"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
)

func liveServer(t *testing.T, f *fixture, userID *string) *httptest.Server {
	t.Helper()
	router := mux.NewRouter()
	require.NoError(t, f.module.RegisterHTTP(router))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = nbcontext.SetUserAuthInRequest(r, auth.UserAuth{AccountId: testAccountID, UserId: *userID})
		router.ServeHTTP(telemetry.WrapResponseWriter(w), r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func requestTicket(t *testing.T, srv *httptest.Server, sessionID string) (int, string) {
	t.Helper()
	resp, err := http.Post(srv.URL+"/ssh-recording/sessions/"+sessionID+"/live-ticket", "application/json", nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body liveTicketResponse
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body.Ticket
}

func dialLive(ctx context.Context, srv *httptest.Server, ticket string) (*websocket.Conn, *http.Response, error) {
	return websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+livePath+ticket,
		&websocket.DialOptions{Subprotocols: []string{"v3.asciicast"}})
}

func TestLiveView(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)
	viewer := testAdminID
	srv := liveServer(t, f, &viewer)

	rec, err := recording.Dial(context.Background(), f.address, f.token(t, f.peer.ID), recording.SessionStartInfo{
		ClaimedPeerID: f.peer.Key, OSUsername: "ubuntu", Cols: 80, Rows: 24,
	})
	require.NoError(t, err)
	defer rec.Close(0)
	var sessionID string
	require.Eventually(t, func() bool {
		list := f.list(t, "?status=recording")
		if len(list.Data) == 1 {
			sessionID = list.Data[0].Id
		}
		return sessionID != ""
	}, 5*time.Second, 20*time.Millisecond)

	code, ticket := requestTicket(t, srv, sessionID)
	require.Equal(t, http.StatusOK, code)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, resp, err := dialLive(ctx, srv, ticket)
	require.NoError(t, err, "the live view upgrades through the response writer wrapper")
	defer conn.CloseNow() //nolint:errcheck
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}

	_, header, err := conn.Read(ctx)
	require.NoError(t, err)
	assert.Contains(t, string(header), `"version"`, "the stream starts with the asciicast header")

	_, err = rec.Write([]byte("live output\r\n"))
	require.NoError(t, err)
	var seen bytes.Buffer
	for !strings.Contains(seen.String(), "live output") {
		_, msg, err := conn.Read(ctx)
		require.NoError(t, err, "output written after connecting reaches the viewer")
		seen.Write(msg)
	}

	_, resp, err = dialLive(ctx, srv, ticket)
	require.Error(t, err, "a ticket works once")
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	_ = resp.Body.Close()

	f.module.sessions.tickets.now = func() time.Time { return time.Now().Add(-time.Hour) }
	_, stale := requestTicket(t, srv, sessionID)
	f.module.sessions.tickets.now = time.Now
	_, resp, err = dialLive(ctx, srv, stale)
	require.Error(t, err, "an expired ticket is refused")
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	_ = resp.Body.Close()

	viewer = testRegularUserID
	code, _ = requestTicket(t, srv, sessionID)
	assert.Equal(t, http.StatusForbidden, code, "a user who may not watch recordings gets no ticket")
}

func TestLiveView_OnlyWhileRecording(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)
	id := recordSession(t, f, "done\r\n")
	viewer := testAdminID
	srv := liveServer(t, f, &viewer)

	code, ticket := requestTicket(t, srv, id)
	assert.NotEqual(t, http.StatusOK, code, "a finished session has no live view")
	assert.Empty(t, ticket)
}

func TestLiveView_RechecksAccessOnConnect(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)
	viewer := testAdminID
	srv := liveServer(t, f, &viewer)

	rec, err := recording.Dial(context.Background(), f.address, f.token(t, f.peer.ID), recording.SessionStartInfo{
		ClaimedPeerID: f.peer.Key, OSUsername: "ubuntu", Cols: 80, Rows: 24,
	})
	require.NoError(t, err)
	defer rec.Close(0)
	var sessionID string
	require.Eventually(t, func() bool {
		if list := f.list(t, "?status=recording"); len(list.Data) == 1 {
			sessionID = list.Data[0].Id
		}
		return sessionID != ""
	}, 5*time.Second, 20*time.Millisecond)

	code, ticket := requestTicket(t, srv, sessionID)
	require.Equal(t, http.StatusOK, code)

	ctx := context.Background()
	admin, err := f.st.GetUserByUserID(ctx, store.LockingStrengthNone, testAdminID)
	require.NoError(t, err)
	admin.Role = types.UserRoleUser
	require.NoError(t, f.st.SaveUser(ctx, admin))

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, resp, err := dialLive(dialCtx, srv, ticket)
	require.Error(t, err, "a demoted viewer's ticket is refused")
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = resp.Body.Close()
}
