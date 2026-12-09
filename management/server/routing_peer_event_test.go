package server

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	routerTypes "github.com/netbirdio/netbird/management/server/networks/routers/types"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
)

func TestRoutingPeerChecker(t *testing.T) {
	const (
		accountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
		peerID    = "ct286bi7qv930dsrrug0"
	)
	ctx := context.Background()

	for name, setup := range map[string]func(t *testing.T, st store.Store){
		"route peer": func(t *testing.T, st store.Store) {
			require.NoError(t, st.SaveRoute(ctx, &route.Route{ID: "r1", AccountID: accountID, Peer: peerID,
				Network: netip.MustParsePrefix("10.0.0.0/24"), NetID: "lan", Enabled: true}))
		},
		"route peer group": func(t *testing.T, st store.Store) {
			require.NoError(t, st.CreateGroup(ctx, &types.Group{ID: "routers", AccountID: accountID, Name: "routers"}))
			require.NoError(t, st.AddPeerToGroup(ctx, accountID, peerID, "routers"))
			require.NoError(t, st.SaveRoute(ctx, &route.Route{ID: "r1", AccountID: accountID, PeerGroups: []string{"routers"},
				Network: netip.MustParsePrefix("10.0.0.0/24"), NetID: "lan", Enabled: true}))
		},
		"disabled route": nil,
		"network router group": func(t *testing.T, st store.Store) {
			require.NoError(t, st.CreateGroup(ctx, &types.Group{ID: "routers", AccountID: accountID, Name: "routers"}))
			require.NoError(t, st.AddPeerToGroup(ctx, accountID, peerID, "routers"))
			require.NoError(t, st.CreateNetworkRouter(ctx, &routerTypes.NetworkRouter{ID: "nr1", AccountID: accountID,
				NetworkID: "net1", PeerGroups: []string{"routers"}, Enabled: true}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			st, cleanup, err := store.NewTestStoreFromSQL(ctx, "testdata/store.sql", t.TempDir())
			require.NoError(t, err)
			t.Cleanup(cleanup)
			if setup == nil {
				require.NoError(t, st.SaveRoute(ctx, &route.Route{ID: "r1", AccountID: accountID, Peer: peerID,
					Network: netip.MustParsePrefix("10.0.0.0/24"), NetID: "lan", Enabled: false}))
				assert.False(t, routingPeerChecker(ctx, st, accountID)(peerID), "a disabled route does not make a routing peer")
				return
			}

			assert.False(t, routingPeerChecker(ctx, st, accountID)(peerID), "not a routing peer before the setup")
			setup(t, st)
			isRouting := routingPeerChecker(ctx, st, accountID)

			peer, err := st.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
			require.NoError(t, err)
			assert.Equal(t, true, peerRemovedMeta(peer, "netbird.cloud", isRouting)["routing_peer"])

			require.NoError(t, st.RemovePeerFromAllGroups(ctx, peerID))
			assert.True(t, isRouting(peerID))
		})
	}
}
