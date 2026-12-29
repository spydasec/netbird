package birddrop

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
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

type recordingPolicy struct {
	mu    sync.Mutex
	fail  bool
	calls []bool
	last  map[string][]string
}

func (p *recordingPolicy) SyncBirdDropPolicy(_ context.Context, accountID string, enabled bool, groups []string) error {
	// The pause widens the window between applying and saving a setting.
	defer time.Sleep(5 * time.Millisecond)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail {
		return errors.New("apply failed")
	}
	p.calls = append(p.calls, enabled)
	if p.last == nil {
		p.last = map[string][]string{}
	}
	if enabled {
		p.last[accountID] = groups
	} else {
		delete(p.last, accountID)
	}
	return nil
}

func newSettingsFixture(t *testing.T, policy PolicySyncer) (*Manager, store.Store) {
	t.Helper()
	ctx := context.Background()
	st, cleanup, err := store.NewTestStoreFromSQL(ctx, "../../../server/testdata/store.sql", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	for _, g := range []string{"drop", "other"} {
		require.NoError(t, st.CreateGroup(ctx, &types.Group{ID: g, AccountID: testAccountID, Name: g, Issued: types.GroupIssuedAPI}))
	}
	m, err := NewManager(st, nil, permissions.NewManager(st), policy)
	require.NoError(t, err)
	return m, st
}

func TestUpdate_FailedApplyKeepsTheOldSetting(t *testing.T) {
	ctx := context.Background()
	policy := &recordingPolicy{}
	m, _ := newSettingsFixture(t, policy)
	_, err := m.Update(ctx, testAccountID, testAdminID, true, []string{"drop"})
	require.NoError(t, err)

	policy.fail = true
	_, err = m.Update(ctx, testAccountID, testAdminID, true, []string{"drop", "other"})
	require.Error(t, err)

	s, err := m.Load(ctx, testAccountID)
	require.NoError(t, err)
	assert.True(t, s.Enabled, "the setting stays enabled")
	assert.Equal(t, []string{"drop"}, s.Groups, "the groups that failed to apply are not saved")
}

func TestReapplyAll_ReconcilesDisabledSettings(t *testing.T) {
	ctx := context.Background()
	policy := &recordingPolicy{}
	m, _ := newSettingsFixture(t, policy)
	_, err := m.Update(ctx, testAccountID, testAdminID, true, []string{"drop"})
	require.NoError(t, err)
	_, err = m.Update(ctx, testAccountID, testAdminID, false, nil)
	require.NoError(t, err)

	policy.calls = nil
	m.ReapplyAll(ctx)
	assert.Equal(t, []bool{false}, policy.calls, "the disabled account is reapplied as disabled")
}

func TestUpdate_ConcurrentChangesStayConsistent(t *testing.T) {
	ctx := context.Background()
	policy := &recordingPolicy{}
	m, _ := newSettingsFixture(t, policy)

	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			groups := []string{"drop"}
			if i%2 == 1 {
				groups = []string{"other"}
			}
			_, _ = m.Update(ctx, testAccountID, testAdminID, i%3 != 0, groups)
		}()
	}
	wg.Wait()

	s, err := m.Load(ctx, testAccountID)
	require.NoError(t, err)
	applied, on := policy.last[testAccountID]
	assert.Equal(t, s.Enabled, on, "the applied rule exists only when the setting is enabled")
	if s.Enabled {
		assert.Equal(t, s.Groups, applied, "the applied groups match the saved ones")
	}
}
