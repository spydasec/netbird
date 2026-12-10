package sshrecording

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/ssh/server/recording"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/metadata"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	sshuserhash "github.com/netbirdio/netbird/shared/sshauth"
)

const (
	testRegularUserID = "f4f6d672-63fb-11ec-90d6-0242ac120003"
	otherAccountID    = "9439-34653001fc3b-bf1c8084-ba50-4ce7"
	otherAdminID      = "other-account-admin"
	networkAdminID    = "network-admin"
)

func recordSession(t *testing.T, f *fixture, output string) string {
	t.Helper()
	ctx := context.Background()
	admin, err := f.st.GetUserByUserID(ctx, store.LockingStrengthNone, testAdminID)
	require.NoError(t, err)
	admin.Name, admin.Email = "Alice Admin", "alice@example.com"
	require.NoError(t, f.st.SaveUser(ctx, admin))
	require.NoError(t, f.st.SaveUser(ctx, &types.User{Id: otherAdminID, AccountID: otherAccountID, Role: types.UserRoleAdmin}))

	hash, err := sshuserhash.HashUserID(testAdminID)
	require.NoError(t, err)
	rec, err := recording.Dial(ctx, f.address, f.token(t, f.peer.ID), recording.SessionStartInfo{
		ClaimedPeerID: f.peer.Key, JWTUserIDHash: hash.String(), OSUsername: "ubuntu", Cols: 80, Rows: 24,
		SourcePeerID: "spoofed", SourcePeerName: "spoofed", SourcePeerIP: f.peer.IP.String(),
	})
	require.NoError(t, err)
	_, err = rec.Write([]byte(output))
	require.NoError(t, err)
	rec.Close(0)
	return f.sessions(t)[0].ID
}

func (f *fixture) get(t *testing.T, accountID, userID, path string) *httptest.ResponseRecorder {
	t.Helper()
	router := mux.NewRouter()
	require.NoError(t, f.module.RegisterHTTP(router))
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: accountID, UserId: userID})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func (f *fixture) list(t *testing.T, query string) api.SSHSessionsResponse {
	t.Helper()
	rec := f.get(t, testAccountID, testAdminID, "/ssh-recording/sessions"+query)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp api.SSHSessionsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp
}

func TestSessionsAPI_ListsAndPlaysRecordings(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)
	id := recordSession(t, f, "ubuntu@web-01:~$ id\r\n")

	resp := f.list(t, "")
	require.Len(t, resp.Data, 1)
	s := resp.Data[0]
	assert.Equal(t, id, s.Id)
	assert.Equal(t, "web-01", s.PeerName)
	assert.Equal(t, "ubuntu", s.OsUsername)
	assert.Equal(t, f.peer.ID, s.SourcePeerId, "the source peer comes from management's records of its IP")
	assert.Equal(t, "web-01", s.SourcePeerName, "not from the producer's claim")
	assert.Equal(t, testAdminID, s.UserId, "the session's user hash resolves to the account user")
	assert.Equal(t, "alice@example.com", s.UserEmail)
	assert.Equal(t, api.SSHSessionStatusCompleted, s.Status)

	assert.Len(t, f.list(t, "?search=ALICE").Data, 1, "search matches the user's name")
	assert.Len(t, f.list(t, "?search=web-0").Data, 1, "and the peer name")
	assert.Empty(t, f.list(t, "?search=nobody").Data)
	assert.Empty(t, f.list(t, "?status=failed").Data, "the status filter applies")

	rec := f.get(t, testAccountID, testAdminID, "/ssh-recording/sessions/"+id+"/recording")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "application/x-asciicast", rec.Header().Get("Content-Type"))
	assert.Contains(t, rec.Body.String(), "$ id", "the decrypted recording is served")

	events, err := f.module.sessions.events.Get(context.Background(), testAccountID, 0, 50, true)
	require.NoError(t, err)
	var viewed bool
	for _, e := range events {
		viewed = viewed || (e.Activity.StringCode() == "ssh_recording.view" && e.InitiatorID == testAdminID && e.TargetID == id)
	}
	assert.True(t, viewed, "watching a recording is recorded in the audit log")
}

func TestSessionsAPI_RestrictsViewers(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)
	id := recordSession(t, f, "secret output\r\n")
	// Network admins may read other events, but not recordings.
	require.NoError(t, f.st.SaveUser(context.Background(), &types.User{Id: networkAdminID, AccountID: testAccountID, Role: types.UserRoleNetworkAdmin}))

	for _, path := range []string{"/ssh-recording/sessions", "/ssh-recording/sessions/" + id, "/ssh-recording/sessions/" + id + "/recording"} {
		rec := f.get(t, testAccountID, testRegularUserID, path)
		assert.Equal(t, http.StatusForbidden, rec.Code, "a regular user may not see %s", path)
		assert.NotContains(t, rec.Body.String(), "secret output")

		rec = f.get(t, testAccountID, networkAdminID, path)
		assert.Equal(t, http.StatusForbidden, rec.Code, "a network admin may not see %s", path)
		assert.NotContains(t, rec.Body.String(), "secret output")

		rec = f.get(t, otherAccountID, otherAdminID, path)
		assert.NotContains(t, rec.Body.String(), "secret output", "another account's admin sees nothing of %s", path)
		if path != "/ssh-recording/sessions" {
			assert.Equal(t, http.StatusNotFound, rec.Code, "another account's session reads as not found")
		}
	}
	var other api.SSHSessionsResponse
	rec := f.get(t, otherAccountID, otherAdminID, "/ssh-recording/sessions")
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &other))
	assert.Empty(t, other.Data, "lists are scoped to the caller's account")
}

func TestSessionsAPI_RejectsBadParameters(t *testing.T) {
	f := newFixture(t)
	for _, q := range []string{"?page=0", "?page_size=1000", "?status=bogus", "?start_date=yesterday"} {
		rec := f.get(t, testAccountID, testAdminID, "/ssh-recording/sessions"+q)
		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, "invalid %s is rejected", q)
	}
	rec := f.get(t, testAccountID, testAdminID, "/ssh-recording/sessions/../../etc/passwd/recording")
	assert.NotEqual(t, http.StatusOK, rec.Code, "a malformed session ID never reaches the file store")
}

func TestSessionsAPI_TruncatedRecording(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)
	viewer := testAdminID
	srv := liveServer(t, f, &viewer)
	id := recordSession(t, f, strings.Repeat("output line\r\n", 10000))

	s, err := f.module.meta.GetSession(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, metadata.StatusCompleted, s.Status)
	info, err := os.Stat(s.CastPath)
	require.NoError(t, err)
	require.NoError(t, os.Truncate(s.CastPath, info.Size()-10))

	fetch := func() ([]byte, error) {
		resp, err := http.Get(srv.URL + "/ssh-recording/sessions/" + id + "/recording")
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return io.ReadAll(resp.Body)
	}

	_, err = fetch()
	assert.Error(t, err, "a truncated completed recording must not download as if whole")

	code := int32(0)
	require.NoError(t, f.module.meta.FinalizeSession(context.Background(), id, time.Now(), &code, metadata.StatusInterrupted))
	body, err := fetch()
	require.NoError(t, err, "an interrupted recording plays what was saved")
	assert.Contains(t, string(body), "output line")
}
