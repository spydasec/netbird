package groupsetting

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/store"
)

const testAccountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"

// Network-map updates carry no NetbirdConfig, so a peer moved into or out of an
// allowed group is pushed a fresh one instead of waiting for its token refresh.
func TestCheckDecision_PushesWhenGroupsFlipIt(t *testing.T) {
	ctx := context.Background()
	st, cleanup, err := store.NewTestStoreFromSQL(ctx, "../../../server/testdata/store.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	m, err := NewManager(Options{Table: "test_group_settings", Name: "Test"}, st, nil, nil)
	require.NoError(t, err)
	_, err = m.apply(ctx, testAccountID, "", true, []string{"allowed"})
	require.NoError(t, err)

	pushed := make(chan string, 4)
	m.OnStaleDecision(func(accountID, peerID string) {
		assert.Equal(t, testAccountID, accountID)
		pushed <- peerID
	})

	m.CheckDecision("peer-1", nil)
	assertNoPush(t, pushed, "a peer never sent a decision is left to its first sync")

	m.Sent("peer-1", testAccountID, true)
	m.CheckDecision("peer-1", []string{"allowed"})
	assertNoPush(t, pushed, "unchanged groups push nothing")

	m.CheckDecision("peer-1", []string{"other"})
	assertPush(t, pushed, "peer-1", "a peer that left the allowed group is pushed")
	m.CheckDecision("peer-1", []string{"other"})
	assertNoPush(t, pushed, "a second fan-out does not push again")

	m.CheckDecision("peer-1", []string{"allowed"})
	assertPush(t, pushed, "peer-1", "a peer added back to the allowed group is pushed")
}

func assertPush(t *testing.T, pushed <-chan string, want, msg string) {
	t.Helper()
	select {
	case id := <-pushed:
		assert.Equal(t, want, id, msg)
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
	}
}

func assertNoPush(t *testing.T, pushed <-chan string, msg string) {
	t.Helper()
	select {
	case id := <-pushed:
		t.Fatalf("%s, but peer %s was pushed", msg, id)
	case <-time.After(100 * time.Millisecond):
	}
}
