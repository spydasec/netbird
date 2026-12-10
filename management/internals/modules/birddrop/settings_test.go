package birddrop

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

const (
	testAccountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	testPeerID    = "ct286bi7qv930dsrrug0"
	testAdminID   = "edafee4e-63fb-11ec-90d6-0242ac120003"
)

type noopPolicy struct{}

func (noopPolicy) SyncBirdDropPolicy(context.Context, string, bool, []string) error { return nil }

// A peer removed from the allowed groups only gets a network-map update, so the
// manager must push it a fresh decision or it keeps listening as if still allowed.
func TestConfig_PeerLeavingTheGroupIsPushed(t *testing.T) {
	ctx := context.Background()
	st, cleanup, err := store.NewTestStoreFromSQL(ctx, "../../../server/testdata/store.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	require.NoError(t, st.CreateGroup(ctx, &types.Group{ID: "drop", AccountID: testAccountID, Name: "drop", Issued: types.GroupIssuedAPI}))

	m, err := NewManager(st, nil, permissions.NewManager(st), noopPolicy{})
	require.NoError(t, err)
	_, err = m.Update(ctx, testAccountID, testAdminID, true, []string{"drop"})
	require.NoError(t, err)

	pushed := make(chan string, 2)
	m.OnStaleDecision(func(_, peerID string) { pushed <- peerID })

	require.True(t, m.Config(testPeerID, []string{"drop"}).GetAllowed(), "a peer in the allowed group may use BirdDrop")
	m.CheckDecision(testPeerID, nil)
	select {
	case id := <-pushed:
		assert.Equal(t, testPeerID, id, "the peer that left the group is pushed")
	case <-time.After(2 * time.Second):
		t.Fatal("a peer that left the allowed group must be pushed a new BirdDrop decision")
	}
	assert.False(t, m.Config(testPeerID, nil).GetAllowed(), "the pushed config turns BirdDrop off")
}
