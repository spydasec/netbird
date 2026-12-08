package sshrecording

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Network-map updates carry no NetbirdConfig, so a peer moved into or out of a
// recorded group is pushed a fresh one instead of waiting for its token refresh.
func TestCheckRequirement_PushesWhenGroupsFlipIt(t *testing.T) {
	f := newFixture(t)
	f.require(t, true)

	pushed := make(chan string, 4)
	f.module.OnStaleRequirement(func(accountID, peerID string) {
		assert.Equal(t, testAccountID, accountID)
		pushed <- peerID
	})

	f.module.CheckRequirement(f.peer.ID, []string{f.group})
	assertNoPush(t, pushed, "a peer never sent a config is left to its first sync")

	require.True(t, f.module.Config(f.peer.ID, []string{f.group}).GetRequired())
	f.module.CheckRequirement(f.peer.ID, []string{f.group})
	assertNoPush(t, pushed, "unchanged groups push nothing")

	f.module.CheckRequirement(f.peer.ID, nil)
	select {
	case id := <-pushed:
		assert.Equal(t, f.peer.ID, id, "the peer that left the recorded group is pushed")
	case <-time.After(2 * time.Second):
		t.Fatal("a peer whose groups no longer require recording must be pushed a new config")
	}
	f.module.CheckRequirement(f.peer.ID, nil)
	assertNoPush(t, pushed, "a second fan-out does not push again")

	f.module.CheckRequirement(f.peer.ID, []string{f.group})
	select {
	case <-pushed:
	case <-time.After(2 * time.Second):
		t.Fatal("a peer added back to the recorded group must be pushed a new config")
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
