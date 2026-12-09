package notifications

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/route"
)

const (
	routingPeerID = "ct286bi7qv930dsrrug0"
	otherPeerID   = "plain-peer"
)

type monitorFixture struct {
	*fixture
	rcv    *receiver
	now    time.Time
	status map[string]nbpeer.PeerStatus
}

func newMonitorFixture(t *testing.T) *monitorFixture {
	t.Helper()
	f := &monitorFixture{fixture: newFixture(t, true), rcv: newReceiver(t), now: time.Now(), status: map[string]nbpeer.PeerStatus{}}
	f.createChannel(t, webhookChannel(f.rcv.srv.URL, true, EventRoutingPeerDisconnect))
	require.NoError(t, f.st.AddPeerToAccount(context.Background(), &nbpeer.Peer{
		ID: otherPeerID, AccountID: testAccountID, Key: "cGxhaW4=", Name: "plain",
		IP: netip.MustParseAddr("100.64.0.20"), Status: &nbpeer.PeerStatus{},
	}))
	require.NoError(t, f.st.SaveRoute(context.Background(), &route.Route{
		ID: "r1", AccountID: testAccountID, Peer: routingPeerID, NetID: "lan",
		Network: netip.MustParsePrefix("10.0.0.0/24"), Enabled: true,
	}))

	mon := f.module.monitor
	mon.now = func() time.Time { return f.now }
	mon.listPeers = func(ctx context.Context, accountID string) ([]*nbpeer.Peer, error) {
		peers, err := f.st.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
		for _, p := range peers {
			if s, ok := f.status[p.ID]; ok {
				p.Status = &s
			}
		}
		return peers, err
	}
	return f
}

func (f *monitorFixture) offlineFor(peerID string, d time.Duration) {
	f.status[peerID] = nbpeer.PeerStatus{Connected: false, LastSeen: f.now.Add(-d)}
}

func (f *monitorFixture) online(peerID string) {
	f.status[peerID] = nbpeer.PeerStatus{Connected: true, LastSeen: f.now}
}

func (f *monitorFixture) scan(t *testing.T) {
	t.Helper()
	f.module.monitor.scan(context.Background())
}

func (f *monitorFixture) expectAlerts(t *testing.T, n int, msg string) {
	t.Helper()
	if n > 0 {
		require.Eventually(t, func() bool { return len(f.rcv.requests()) >= n }, 5*time.Second, 10*time.Millisecond, msg)
	}
	time.Sleep(100 * time.Millisecond)
	assert.Len(t, f.rcv.requests(), n, msg)
}

func TestMonitor_ReportsEachOutageOnce(t *testing.T) {
	f := newMonitorFixture(t)
	f.online(routingPeerID)
	f.scan(t)

	f.offlineFor(routingPeerID, disconnectGrace-time.Minute)
	f.scan(t)
	f.expectAlerts(t, 0, "a peer offline for less than the grace period is not reported")

	f.offlineFor(routingPeerID, disconnectGrace+time.Minute)
	f.scan(t)
	f.expectAlerts(t, 1, "a routing peer offline past the grace period is reported")
	r := f.rcv.requests()[0]
	assert.Equal(t, EventRoutingPeerDisconnect, r.payload.Type)
	assert.Equal(t, routingPeerID, r.payload.TargetID)
	assert.Contains(t, r.payload.Meta, "last_seen")

	f.now = f.now.Add(10 * time.Minute)
	f.scan(t)
	f.expectAlerts(t, 1, "the same outage is reported once")

	f.online(routingPeerID)
	f.scan(t)
	f.offlineFor(routingPeerID, disconnectGrace+time.Minute)
	f.scan(t)
	f.expectAlerts(t, 2, "a new outage after reconnecting is reported again")
}

func TestMonitor_FirstScanReportsNothing(t *testing.T) {
	f := newMonitorFixture(t)
	f.offlineFor(routingPeerID, time.Hour)
	f.scan(t)
	f.scan(t)
	f.expectAlerts(t, 0, "an outage that predates the monitor is not reported")
}

func TestMonitor_IgnoresOtherPeersAndUnsubscribedAccounts(t *testing.T) {
	f := newMonitorFixture(t)
	f.scan(t)

	peers, err := f.module.monitor.routingPeers(context.Background(), testAccountID)
	require.NoError(t, err)
	require.Len(t, peers, 1, "the account has a routing and a plain peer")
	f.offlineFor(otherPeerID, time.Hour)
	f.scan(t)
	f.expectAlerts(t, 0, "a peer that routes nothing is not reported")

	channels, err := f.module.channels.list(context.Background(), testAccountID)
	require.NoError(t, err)
	channels[0].EventTypes = []EventType{EventUserJoin}
	require.NoError(t, f.module.channels.update(context.Background(), channels[0]))
	f.offlineFor(routingPeerID, time.Hour)
	f.scan(t)
	f.expectAlerts(t, 0, "an account with no channel for the event is not scanned")
}
