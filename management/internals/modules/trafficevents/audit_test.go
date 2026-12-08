package trafficevents

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

func sendAcked(t *testing.T, stream flowproto.FlowService_EventsClient, events ...*flowproto.FlowEvent) {
	t.Helper()
	for _, ev := range events {
		require.NoError(t, stream.Send(ev))
		ack, err := stream.Recv()
		require.NoError(t, err)
		require.Equal(t, ev.EventId, ack.EventId, "event must be acknowledged")
	}
}

func aggregatedEvent(t *testing.T, reporter *nbpeer.Peer, flowID uuid.UUID, rxBytes uint64) *flowproto.FlowEvent {
	ev := flowEvent(t, reporter, flowID, flowproto.Type_TYPE_UNKNOWN, rxBytes)
	ev.FlowFields.NumOfStarts = 1
	return ev
}

func openStream(t *testing.T, f *fixture) flowproto.FlowService_EventsClient {
	t.Helper()
	stream := f.dial(t, f.tokenFor(t, f.alpha.ID))
	expectInitiator(t, stream)
	return stream
}

func TestAudit_AggregatedEventsAreTypedAndSummed(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	stream := openStream(t, f)

	flowID := uuid.New()
	sendAcked(t, stream, aggregatedEvent(t, f.alpha, flowID, 100), aggregatedEvent(t, f.alpha, flowID, 50))

	resp := listEvents(t, f, "?type=TYPE_START")
	require.Len(t, resp.Data, 1, "aggregated start counts must match the TYPE_START filter")
	assert.Equal(t, 150, resp.Data[0].RxBytes, "per-window byte deltas of aggregated reports add up")
	assert.Equal(t, 2, resp.Data[0].NumOfStarts)
	assert.Equal(t, "TYPE_START", resp.Data[0].Events[0].Type)
}

func TestAudit_ResentEventIsNotCountedTwice(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	stream := openStream(t, f)

	ev := aggregatedEvent(t, f.alpha, uuid.New(), 100)
	sendAcked(t, stream, ev, ev)

	resp := listEvents(t, f, "")
	require.Len(t, resp.Data, 1)
	assert.Equal(t, 1, resp.Data[0].NumOfStarts, "a client retry of an acknowledged event must not double the counts")
	assert.Equal(t, 100, resp.Data[0].RxBytes)
	assert.Len(t, resp.Data[0].Events, 1)
}

func TestAudit_FarOffTimestampsAreClamped(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	stream := openStream(t, f)

	ev := flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0)
	ev.Timestamp = timestamppb.New(time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC))
	sendAcked(t, stream, ev)

	resp := listEvents(t, f, "")
	require.Len(t, resp.Data, 1)
	assert.WithinDuration(t, time.Now(), resp.Data[0].Events[0].Timestamp, time.Minute,
		"a future timestamp must be replaced so the row cannot escape retention")
}

func TestAudit_MalformedEventsAreDroppedButAcknowledged(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	stream := openStream(t, f)

	badRule := flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0)
	badRule.FlowFields.RuleId = []byte(strings.Repeat("x", 1<<20))
	nulRule := flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0)
	nulRule.FlowFields.RuleId = []byte("a\x00b")
	badFlowID := flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0)
	badFlowID.FlowFields.FlowId = []byte("short")
	hugeCounter := flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_END, 1<<63)

	// Acknowledged so the client stops resending, and the stream stays usable.
	sendAcked(t, stream, badRule, nulRule, badFlowID, hugeCounter)
	sendAcked(t, stream, flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0))
	assert.Len(t, listEvents(t, f, "").Data, 1, "only the valid event is stored")
}

func TestAudit_PeerCannotReportFlowsItIsNotPartOf(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	stream := openStream(t, f)

	// alpha claims beta connected to some outside host; alpha routes nothing.
	ev := flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0)
	ev.FlowFields.SourceIp = netip.MustParseAddr("100.64.0.2").AsSlice()
	ev.FlowFields.DestIp = netip.MustParseAddr("10.9.9.9").AsSlice()
	sendAcked(t, stream, ev)
	assert.Empty(t, listEvents(t, f, "").Data, "a fabricated flow between other parties is not stored")
}

func TestAudit_DisablingLoggingEndsOpenStreams(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	f.module.receiver.reauthorizeEvery = 0
	stream := openStream(t, f)
	sendAcked(t, stream, flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0))

	f.setLogging(t, types.ExtraSettings{FlowEnabled: false})
	require.NoError(t, stream.Send(flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0)))
	_, err := stream.Recv()
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "an open stream is cut off once logging is disabled")
	assert.Len(t, listEvents(t, f, "").Data, 1, "nothing is stored after logging was disabled")
}

func TestAudit_PendingOrExpiredPeersAreRefused(t *testing.T) {
	for name, st := range map[string]nbpeer.PeerStatus{
		"pending approval": {RequiresApproval: true},
		"login expired":    {LoginExpired: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
			require.NoError(t, f.st.SavePeerStatus(context.Background(), testAccountID, f.alpha.ID, st))

			stream := f.dial(t, f.tokenFor(t, f.alpha.ID))
			_, err := stream.Recv()
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}

func TestAudit_BlockedOwnerIsRefused(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	ctx := context.Background()
	user, err := f.st.GetUserByUserID(ctx, store.LockingStrengthNone, testAdminID)
	require.NoError(t, err)
	user.Blocked = true
	require.NoError(t, f.st.SaveUser(ctx, user))

	stream := f.dial(t, f.tokenFor(t, f.alpha.ID))
	_, err = stream.Recv()
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "a blocked user's peer may not report traffic")
}

func TestAudit_NewStreamReplacesOldOne(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	first := openStream(t, f)
	second := openStream(t, f)

	_, err := first.Recv()
	assert.Error(t, err, "the older stream of the same peer is closed")
	sendAcked(t, second, flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0))
}

func TestAudit_SettingsChangeNotifies(t *testing.T) {
	f := newFixture(t)
	var changed []string
	f.module.Settings.OnChange(func(accountID string) { changed = append(changed, accountID) })

	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	assert.Equal(t, []string{testAccountID}, changed, "a change, and only a change, triggers the config push")
}

func TestAudit_SearchWildcardsAreLiteral(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	sendAcked(t, openStream(t, f), flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0))

	assert.Empty(t, listEvents(t, f, "?search=_").Data, "underscore is matched literally, not as a wildcard")
	assert.Empty(t, listEvents(t, f, "?search=%25").Data, "percent is matched literally")
	assert.Len(t, listEvents(t, f, "?search=alph").Data, 1)
}

func TestAudit_DateFilterHonoursOffsets(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	sendAcked(t, openStream(t, f), flowEvent(t, f.alpha, uuid.New(), flowproto.Type_TYPE_START, 0))

	// One hour ago, written with a +05:00 offset.
	start := time.Now().Add(-time.Hour).In(time.FixedZone("plus5", 5*3600)).Format(time.RFC3339)
	assert.Len(t, listEvents(t, f, "?start_date="+strings.ReplaceAll(start, "+", "%2B")).Data, 1,
		"a start date in another time zone still includes the event")
}

func TestAudit_SubEventsAreCapped(t *testing.T) {
	f := newFixture(t)
	f.setLogging(t, types.ExtraSettings{FlowEnabled: true})
	stream := openStream(t, f)
	flowID := uuid.New()
	for i := 0; i < maxSubEvents+10; i++ {
		sendAcked(t, stream, flowEvent(t, f.alpha, flowID, flowproto.Type_TYPE_END, uint64(i)))
	}
	resp := listEvents(t, f, "")
	require.Len(t, resp.Data, 1)
	assert.Len(t, resp.Data[0].Events, maxSubEvents, "a flow reported over and over keeps a bounded event list")
}

func TestAudit_PageBounds(t *testing.T) {
	f := newFixture(t)
	for _, q := range []string{"?page_size=50000", "?page=9223372036854775807", "?page=0"} {
		req := listRequest(t, f, q)
		assert.Equal(t, http.StatusUnprocessableEntity, req, "out of range paging is rejected: %s", q)
	}
}
