package trafficevents

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	"github.com/netbirdio/netbird/management/internals/modules/peertoken"
	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/server/activity"
	activitystore "github.com/netbirdio/netbird/management/server/activity/store"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/util/crypt"
)

const (
	testAccountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	testPeerID    = "ct286bi7qv930dsrrug0"
	testAdminID   = "edafee4e-63fb-11ec-90d6-0242ac120003"
	testPolicyID  = "cs1tnh0hhcjnqoiuebf0"
)

type storeGroups struct{ st store.Store }

func (g storeGroups) GetPeerGroupIDs(ctx context.Context, accountID, peerID string) ([]string, error) {
	return g.st.GetPeerGroupIDs(ctx, store.LockingStrengthNone, accountID, peerID)
}

type fixture struct {
	st         store.Store
	eventStore activity.Store
	module     *Module
	alpha      *nbpeer.Peer
	beta       *nbpeer.Peer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()

	st, cleanup, err := store.NewTestStoreFromSQL(ctx, "../../../server/testdata/store.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	key, err := crypt.GenerateKey()
	require.NoError(t, err)
	eventStore, err := activitystore.NewSqlStore(ctx, t.TempDir(), key)
	require.NoError(t, err)
	t.Cleanup(func() { _ = eventStore.Close(ctx) })

	alpha, err := st.GetPeerByID(ctx, store.LockingStrengthNone, testAccountID, testPeerID)
	require.NoError(t, err)
	alpha.Name, alpha.DNSLabel, alpha.UserID = "alpha", "alpha", testAdminID
	alpha.IP = netip.MustParseAddr("100.64.0.1")
	require.NoError(t, st.SavePeer(ctx, testAccountID, alpha))

	betaKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	beta := &nbpeer.Peer{
		ID: "beta-peer", AccountID: testAccountID, Key: betaKey.PublicKey().String(), Name: "beta", DNSLabel: "beta",
		IP: netip.MustParseAddr("100.64.0.2"), Status: &nbpeer.PeerStatus{}, Meta: nbpeer.PeerSystemMeta{OS: "linux"},
	}
	require.NoError(t, st.AddPeerToAccount(ctx, beta))

	m, err := New(Config{URL: "https://netbird.example.com:443", StoreEncryptionKey: key}, st, eventStore, storeGroups{st}, permissions.NewManager(st))
	require.NoError(t, err)
	t.Cleanup(m.Stop)
	return &fixture{st: st, eventStore: eventStore, module: m, alpha: alpha, beta: beta}
}

func (f *fixture) setLogging(t *testing.T, extra types.ExtraSettings) {
	t.Helper()
	_, err := f.module.Settings.UpdateExtraSettings(context.Background(), testAccountID, testAdminID, &extra)
	require.NoError(t, err)
}

func (f *fixture) dial(t *testing.T, authorization string) flowproto.FlowService_EventsClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	f.module.RegisterGRPC(srv)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	ctx := context.Background()
	if authorization != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", authorization)
	}
	stream, err := flowproto.NewFlowServiceClient(conn).Events(ctx)
	require.NoError(t, err)
	return stream
}

func expectInitiator(t *testing.T, stream flowproto.FlowService_EventsClient) {
	t.Helper()
	ack, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, ack.IsInitiator, "an accepted stream starts with the initiator acknowledgement")
}

func (f *fixture) tokenFor(t *testing.T, peerID string) string {
	t.Helper()
	payload, signature, err := f.module.Flow.signer.Issue(peerID)
	require.NoError(t, err)
	return "Bearer " + signature + "." + payload
}

func flowEvent(t *testing.T, reporter *nbpeer.Peer, flowID uuid.UUID, typ flowproto.Type, rxBytes uint64) *flowproto.FlowEvent {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(reporter.Key)
	require.NoError(t, err)
	eventID := uuid.New()
	return &flowproto.FlowEvent{
		EventId:   eventID[:],
		Timestamp: timestamppb.Now(),
		PublicKey: key,
		FlowFields: &flowproto.FlowFields{
			FlowId:         flowID[:],
			Type:           typ,
			RuleId:         []byte(testPolicyID),
			Direction:      flowproto.Direction_EGRESS,
			Protocol:       6,
			SourceIp:       netip.MustParseAddr("100.64.0.1").AsSlice(),
			DestIp:         netip.MustParseAddr("100.64.0.2").AsSlice(),
			ConnectionInfo: &flowproto.FlowFields_PortInfo{PortInfo: &flowproto.PortInfo{SourcePort: 51000, DestPort: 22}},
			RxBytes:        rxBytes,
		},
	}
}

func serveList(f *fixture, query string) *httptest.ResponseRecorder {
	router := mux.NewRouter()
	f.module.RegisterHTTP(router)
	req := httptest.NewRequest(http.MethodGet, "/events/network-traffic"+query, nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: testAccountID, UserId: testAdminID})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func listRequest(t *testing.T, f *fixture, query string) int {
	t.Helper()
	return serveList(f, query).Code
}

func listEvents(t *testing.T, f *fixture, query string) api.NetworkTrafficEventsResponse {
	t.Helper()
	rec := serveList(f, query)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var resp api.NetworkTrafficEventsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp
}

func TestReceiver_StoresAndServesFlows(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true, FlowPacketCounterEnabled: true})

	stream := f.dial(t, f.tokenFor(t, f.alpha.ID))
	expectInitiator(t, stream)
	flowID := uuid.New()
	for _, ev := range []*flowproto.FlowEvent{
		flowEvent(t, f.alpha, flowID, flowproto.Type_TYPE_START, 0),
		flowEvent(t, f.alpha, flowID, flowproto.Type_TYPE_END, 4096),
	} {
		require.NoError(t, stream.Send(ev))
		ack, err := stream.Recv()
		require.NoError(t, err)
		assert.Equal(t, ev.EventId, ack.EventId, "each stored event is acknowledged")
	}

	resp := listEvents(t, f, "")
	require.Len(t, resp.Data, 1, "start and end of one flow from one reporter share a row")
	got := resp.Data[0]
	assert.Equal(t, flowID.String(), got.FlowId)
	assert.Equal(t, f.alpha.ID, got.ReporterId)
	assert.Equal(t, "alpha", got.Source.Name, "the source IP resolves to its peer")
	assert.Equal(t, "PEER", got.Destination.Type)
	assert.Equal(t, "beta", got.Destination.Name)
	assert.Equal(t, "100.64.0.2:22", got.Destination.Address)
	assert.Equal(t, "Default", got.Policy.Name, "the rule ID resolves to the policy that allowed the flow")
	assert.Equal(t, testAdminID, got.User.Id, "the flow is attributed to the source peer's owner")
	assert.Equal(t, 4096, got.RxBytes, "the end event's byte total is kept")
	assert.Len(t, got.Events, 2, "both events of the flow are listed")

	assert.Len(t, listEvents(t, f, "?type=TYPE_DROP").Data, 0, "a type filter excludes flows without that event")
	assert.Len(t, listEvents(t, f, "?search=BETA").Data, 1, "search matches endpoint names case-insensitively")
	assert.Len(t, listEvents(t, f, "?protocol=17").Data, 0, "the protocol filter excludes TCP flows")
	assert.Len(t, listEvents(t, f, "?connection_type=P2P").Data, 1, "peer to peer flows are P2P")
}

func TestReceiver_RejectsForgedReporter(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})

	// alpha's token, but the event claims to come from beta.
	stream := f.dial(t, f.tokenFor(t, f.alpha.ID))
	expectInitiator(t, stream)
	require.NoError(t, stream.Send(flowEvent(t, f.beta, uuid.New(), flowproto.Type_TYPE_START, 0)))
	_, err := stream.Recv()
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "an event for another peer's key must be refused")
	assert.Empty(t, listEvents(t, f, "").Data, "the forged event must not be stored")
}

func TestReceiver_RequiresValidToken(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})

	for name, authorization := range map[string]string{
		"missing":  "",
		"garbage":  "Bearer nonsense",
		"tampered": f.tokenFor(t, f.alpha.ID) + "x",
	} {
		t.Run(name, func(t *testing.T) {
			stream := f.dial(t, authorization)
			_, err := stream.Recv()
			assert.Equal(t, codes.Unauthenticated, status.Code(err), "a stream without a valid token is refused")
		})
	}
}

func TestReceiver_RefusesPeersNotLogged(t *testing.T) {
	f := newFixture(t)

	stream := f.dial(t, f.tokenFor(t, f.alpha.ID))
	_, err := stream.Recv()
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "with logging off, even a valid token is refused")

	f.setLogging(t, types.ExtraSettings{FlowEnabled: true, FlowGroups: []string{"no-such-group"}})
	stream = f.dial(t, f.tokenFor(t, f.alpha.ID))
	_, err = stream.Recv()
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "a peer outside the logged groups is refused")
}

func TestToken_Expires(t *testing.T) {
	signer, err := peertoken.NewSigner("key", tokenDomain)
	require.NoError(t, err)
	payload, signature, err := signer.Issue("peer")
	require.NoError(t, err)

	claims, err := signer.Verify("Bearer " + signature + "." + payload)
	require.NoError(t, err)
	assert.Equal(t, "peer", claims.PeerID)

	signer.SetClock(func() time.Time { return time.Now().Add(peertoken.TTL + time.Minute) })
	_, err = signer.Verify("Bearer " + signature + "." + payload)
	assert.ErrorIs(t, err, peertoken.ErrInvalidToken, "an expired token is refused")

	other, err := peertoken.NewSigner("other-key", tokenDomain)
	require.NoError(t, err)
	_, err = other.Verify("Bearer " + signature + "." + payload)
	assert.ErrorIs(t, err, peertoken.ErrInvalidToken, "a token signed with another key is refused")

	otherService, err := peertoken.NewSigner("key", "another-service")
	require.NoError(t, err)
	_, err = otherService.Verify("Bearer " + signature + "." + payload)
	assert.ErrorIs(t, err, peertoken.ErrInvalidToken, "a token for one service is refused by another")
}

func TestFlowConfig(t *testing.T) {
	f := newFixture(t)
	p := f.module.Flow

	cfg := p.FlowConfig(f.alpha.ID, []string{"g1"}, &types.ExtraSettings{})
	require.NotNil(t, cfg)
	assert.False(t, cfg.Enabled, "logging off sends a disabled config")
	assert.NotNil(t, cfg.Interval, "a disabled config still carries an interval, which clients require")

	cfg = p.FlowConfig(f.alpha.ID, []string{"g1"}, &types.ExtraSettings{FlowEnabled: true, FlowGroups: []string{"g2"}})
	assert.False(t, cfg.Enabled, "peers outside the logged groups do not log")

	cfg = p.FlowConfig(f.alpha.ID, []string{"g2"}, &types.ExtraSettings{FlowEnabled: true, FlowGroups: []string{"g2"}, FlowPacketCounterEnabled: true})
	assert.True(t, cfg.Enabled, "peers in a logged group log")
	assert.True(t, cfg.Counters)
	assert.Equal(t, "https://netbird.example.com:443", cfg.Url)
	claims, err := p.signer.Verify("Bearer " + cfg.TokenSignature + "." + cfg.TokenPayload)
	require.NoError(t, err, "the issued token verifies")
	assert.Equal(t, f.alpha.ID, claims.PeerID)

	assert.Nil(t, (&FlowConfigProvider{signer: p.signer}).FlowConfig(f.alpha.ID, nil, &types.ExtraSettings{FlowEnabled: true}),
		"without a public URL the config is left untouched")
}

func TestSettings_PersistAndAudit(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	changed, err := f.module.Settings.UpdateExtraSettings(ctx, testAccountID, testAdminID,
		&types.ExtraSettings{FlowEnabled: true, FlowGroups: []string{"b", "a"}, FlowDnsCollectionEnabled: true})
	require.NoError(t, err)
	assert.True(t, changed)

	got, err := f.module.Settings.GetExtraSettings(ctx, testAccountID)
	require.NoError(t, err)
	assert.True(t, got.FlowEnabled)
	assert.Equal(t, []string{"a", "b"}, got.FlowGroups)
	assert.True(t, got.FlowDnsCollectionEnabled)

	changed, err = f.module.Settings.UpdateExtraSettings(ctx, testAccountID, testAdminID,
		&types.ExtraSettings{FlowEnabled: true, FlowGroups: []string{"a", "b"}, FlowDnsCollectionEnabled: true})
	require.NoError(t, err)
	assert.False(t, changed, "the same settings in another order are not a change")

	events, err := f.eventStore.Get(ctx, testAccountID, 0, 10, false)
	require.NoError(t, err)
	var codes []string
	for _, e := range events {
		codes = append(codes, e.Activity.StringCode())
	}
	assert.ElementsMatch(t, []string{"account.settings.extra.flow.enable", "account.settings.extra.flow.group.add", "account.settings.extra.flow.group.add"}, codes)
}

func TestRetention_DeletesOldFlows(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := &eventRecord{AccountID: testAccountID, ReporterID: "r", FlowID: "old", Timestamp: time.Now().Add(-40 * 24 * time.Hour)}
	recent := &eventRecord{AccountID: testAccountID, ReporterID: "r", FlowID: "recent", Timestamp: time.Now()}
	require.NoError(t, f.module.events.save(ctx, "e1", old))
	require.NoError(t, f.module.events.save(ctx, "e2", recent))

	f.module.cleanup(ctx)

	resp := listEvents(t, f, "")
	require.Len(t, resp.Data, 1, "flows older than the retention period are deleted")
	assert.Equal(t, "recent", resp.Data[0].FlowId)
}

func TestReceiver_ResolvesPeersThatJoinedAfterTheSnapshot(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})

	warm := f.dial(t, f.tokenFor(t, f.alpha.ID))
	expectInitiator(t, warm)
	require.NoError(t, warm.Send(flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0)))
	_, err := warm.Recv()
	require.NoError(t, err)

	gammaKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	gamma := &nbpeer.Peer{
		ID: "gamma-peer", AccountID: testAccountID, Key: gammaKey.PublicKey().String(), Name: "browser-client", DNSLabel: "browser-client",
		IP: netip.MustParseAddr("100.64.0.3"), Status: &nbpeer.PeerStatus{},
	}
	require.NoError(t, f.st.AddPeerToAccount(context.Background(), gamma))
	// Age the cached snapshot past the reload limit, as if the peer joined a few seconds later.
	e := f.module.receiver.enricher
	e.mu.Lock()
	e.snapshots[testAccountID].loadedAt = time.Now().Add(-2 * snapshotMinAge)
	e.mu.Unlock()

	stream := f.dial(t, f.tokenFor(t, gamma.ID))
	expectInitiator(t, stream)
	ev := flowEvent(t, gamma, uuid.New(), flowproto.Type_TYPE_START, 0)
	ev.FlowFields.SourceIp = gamma.IP.AsSlice()
	ev.FlowFields.DestIp = f.alpha.IP.AsSlice()
	require.NoError(t, stream.Send(ev))
	_, err = stream.Recv()
	require.NoError(t, err)

	var got *api.NetworkTrafficEvent
	for _, row := range listEvents(t, f, "").Data {
		if row.ReporterId == gamma.ID {
			got = &row
		}
	}
	require.NotNil(t, got, "the new peer's own event is stored, not dropped as coming from a stranger")
	assert.Equal(t, "browser-client", got.Source.Name, "the new peer's address resolves to its name")
	assert.Equal(t, "alpha", got.Destination.Name)
}
