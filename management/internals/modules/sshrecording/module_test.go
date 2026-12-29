package sshrecording

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/ssh/server/recording"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/crypt"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/metadata"
	activitystore "github.com/netbirdio/netbird/management/server/activity/store"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	nbcrypt "github.com/netbirdio/netbird/util/crypt"
)

const (
	testAccountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	testPeerID    = "ct286bi7qv930dsrrug0"
	testAdminID   = "edafee4e-63fb-11ec-90d6-0242ac120003"
)

type storeGroups struct{ st store.Store }

func (g storeGroups) GetPeerGroupIDs(ctx context.Context, accountID, peerID string) ([]string, error) {
	return g.st.GetPeerGroupIDs(ctx, store.LockingStrengthNone, accountID, peerID)
}

type fixture struct {
	st      store.Store
	module  *Module
	peer    *nbpeer.Peer
	group   string
	address string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()

	st, cleanup, err := store.NewTestStoreFromSQL(ctx, "../../../server/testdata/store.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	key, err := nbcrypt.GenerateKey()
	require.NoError(t, err)
	eventStore, err := activitystore.NewSqlStore(ctx, t.TempDir(), key)
	require.NoError(t, err)
	t.Cleanup(func() { _ = eventStore.Close(ctx) })

	peer, err := st.GetPeerByID(ctx, store.LockingStrengthNone, testAccountID, testPeerID)
	require.NoError(t, err)
	peer.Name, peer.IP = "web-01", netip.MustParseAddr("100.64.0.10")
	require.NoError(t, st.SavePeer(ctx, testAccountID, peer))
	require.NoError(t, st.CreateGroup(ctx, &types.Group{ID: "recorded", AccountID: testAccountID, Name: "recorded", Issued: types.GroupIssuedAPI}))
	require.NoError(t, st.AddPeerToGroup(ctx, testAccountID, testPeerID, "recorded"))
	groups := []string{"recorded"}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	m, err := New(Config{URL: "http://" + lis.Addr().String(), StoreEncryptionKey: key, DataDir: t.TempDir()},
		st, eventStore, storeGroups{st}, permissions.NewManager(st))
	require.NoError(t, err)
	m.Start(ctx)
	t.Cleanup(m.Stop)

	srv := grpc.NewServer()
	m.RegisterGRPC(srv)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	return &fixture{st: st, module: m, peer: peer, group: groups[0], address: "http://" + lis.Addr().String()}
}

func (f *fixture) require(t *testing.T, enabled bool) {
	t.Helper()
	var groups []string
	if enabled {
		groups = []string{f.group}
	}
	_, err := f.module.Settings.Update(context.Background(), testAccountID, testAdminID, enabled, groups)
	require.NoError(t, err)
}

func (f *fixture) token(t *testing.T, peerID string) string {
	t.Helper()
	payload, signature, err := f.module.signer.Issue(peerID)
	require.NoError(t, err)
	return "Bearer " + signature + "." + payload
}

func (f *fixture) dial(t *testing.T, token, claimedPeer string) (*recording.Session, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return recording.Dial(ctx, f.address, token, recording.SessionStartInfo{
		SessionID: "client-proposed", ClaimedPeerID: claimedPeer, OSUsername: "ubuntu", Cols: 80, Rows: 24,
	})
}

func (f *fixture) sessions(t *testing.T) []*metadata.Session {
	t.Helper()
	var out []*metadata.Session
	require.Eventually(t, func() bool {
		var err error
		out, _, err = f.module.meta.ListSessions(context.Background(), metadata.ListFilter{AccountID: testAccountID})
		require.NoError(t, err)
		return len(out) > 0 && out[0].Status != metadata.StatusRecording
	}, 5*time.Second, 20*time.Millisecond)
	return out
}

func TestRecording_PeerStreamsToManagement(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)

	cfg := f.module.Config(f.peer.ID, []string{f.group})
	require.True(t, cfg.GetRequired(), "a peer in a recorded group must record")
	require.Equal(t, f.address, cfg.GetUrl())
	token := "Bearer " + cfg.GetTokenSignature() + "." + cfg.GetTokenPayload()

	rec, err := f.dial(t, token, f.peer.Key)
	require.NoError(t, err, "the SSH server's recording client is accepted with the token from its config")
	_, err = rec.Write([]byte("ubuntu@web-01:~$ uname -a\r\n"))
	require.NoError(t, err)
	rec.Close(0)

	sessions := f.sessions(t)
	require.Len(t, sessions, 1)
	s := sessions[0]
	assert.Equal(t, testAccountID, s.AccountID, "the recording belongs to the peer's account")
	assert.Equal(t, f.peer.ID, s.PeerID)
	assert.Equal(t, "web-01", s.PeerName)
	assert.Equal(t, "ubuntu", s.OSUsername, "the encrypted OS username reads back")
	assert.Equal(t, metadata.StatusCompleted, s.Status)

	r, err := f.module.storage.OpenReader(s.ID)
	require.NoError(t, err)
	defer r.Close()
	cast, err := io.ReadAll(crypt.NewStreamReader(r, f.module.gcm))
	require.NoError(t, err, "the stored recording decrypts")
	assert.Contains(t, string(cast), "uname -a", "the session output is in the recording")
}

func TestRecording_RefusesUnauthorizedStreams(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)
	other := &nbpeer.Peer{ID: "other-peer", AccountID: testAccountID, Key: "b3RoZXI=", Name: "other", IP: netip.MustParseAddr("100.64.0.11"), Status: &nbpeer.PeerStatus{}}
	require.NoError(t, f.st.AddPeerToAccount(context.Background(), other))

	for name, tc := range map[string]struct{ token, claimed string }{
		"no token":                    {"Bearer ", f.peer.Key},
		"tampered token":              {f.token(t, f.peer.ID) + "x", f.peer.Key},
		"token for another peer":      {f.token(t, other.ID), f.peer.Key},
		"claims its ID, not its key":  {f.token(t, f.peer.ID), f.peer.ID},
		"peer outside recorded group": {f.token(t, other.ID), other.Key},
	} {
		t.Run(name, func(t *testing.T) {
			assertRefused(t, f, tc.token, tc.claimed)
		})
	}
	sessions, _, err := f.module.meta.ListSessions(context.Background(), metadata.ListFilter{AccountID: testAccountID})
	require.NoError(t, err)
	assert.Empty(t, sessions, "nothing is recorded from a refused stream")
}

func TestRecording_RefusesWhenTurnedOff(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)
	token := f.token(t, f.peer.ID)
	f.require(t, false)

	assert.False(t, f.module.Config(f.peer.ID, []string{f.group}).GetRequired(), "peers are told recording is off")
	assertRefused(t, f, token, f.peer.Key)
	sessions, _, err := f.module.meta.ListSessions(context.Background(), metadata.ListFilter{AccountID: testAccountID})
	require.NoError(t, err)
	assert.Empty(t, sessions, "management stores nothing once recording is off")
}

func assertRefused(t *testing.T, f *fixture, token, claimed string) {
	t.Helper()
	rec, err := f.dial(t, token, claimed)
	if rec != nil {
		rec.Close(0)
	}
	require.Error(t, err, "Dial must fail when management refuses the recording")
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "Dial reports management's refusal, not a timeout: %v", err)
}

func TestRecording_ConfigFailsClosedWithoutAddress(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)
	f.module.url = ""

	cfg := f.module.Config(f.peer.ID, []string{f.group})
	assert.True(t, cfg.GetRequired(), "recording stays required")
	assert.Empty(t, cfg.GetUrl(), "without an address the peer cannot record, so it refuses SSH sessions")
}

func TestRecording_RetentionDeletesOldSessions(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)
	rec, err := f.dial(t, f.token(t, f.peer.ID), f.peer.Key)
	require.NoError(t, err)
	rec.Close(0)
	s := f.sessions(t)[0]

	f.module.retention = -time.Hour
	f.module.sweep(context.Background())

	left, _, err := f.module.meta.ListSessions(context.Background(), metadata.ListFilter{AccountID: testAccountID})
	require.NoError(t, err)
	assert.Empty(t, left, "sessions past retention are deleted")
	_, err = f.module.storage.OpenReader(s.ID)
	assert.Error(t, err, "and so are their recording files")
}

func TestNew_RequiresAnEncryptionKey(t *testing.T) {
	_, err := New(Config{DataDir: t.TempDir()}, nil, nil, nil, nil)
	assert.ErrorIs(t, err, ErrNoEncryptionKey)
	assert.False(t, strings.Contains(deriveKey("k", castKeyDomain), deriveKey("k", fieldKeyDomain)),
		"each use gets its own key")
}

func TestConfig_FailsClosed(t *testing.T) {
	f := newFixture(t)
	cfg := f.module.Config("no-such-peer", nil)
	require.NotNil(t, cfg, "a nil config would keep a new peer's default of no recording")
	assert.True(t, cfg.GetRequired())
	assert.Empty(t, cfg.GetUrl(), "no URL, so the peer refuses SSH")
}
