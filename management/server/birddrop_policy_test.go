package server

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/birddrop"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

type birdDropFixture struct {
	am        *DefaultAccountManager
	settings  *birddrop.Manager
	accountID string
	alpha     *nbpeer.Peer
	beta      *nbpeer.Peer
	outsider  *nbpeer.Peer
	group     string
}

func newBirdDropFixture(t *testing.T) *birdDropFixture {
	t.Helper()
	ctx := context.Background()
	am, _, _ := createManagerWithNetworkMapStore(t)

	account, err := createAccount(am, "birddrop", userID, "")
	require.NoError(t, err)
	account.Settings.PeerLoginExpirationEnabled = false
	require.NoError(t, am.Store.SaveAccountSettings(ctx, account.Id, account.Settings))
	policies, err := am.ListPolicies(ctx, account.Id, userID)
	require.NoError(t, err)
	for _, p := range policies {
		require.NoError(t, am.DeletePolicy(ctx, account.Id, p.ID, userID))
	}

	key, err := am.CreateSetupKey(ctx, account.Id, "birddrop", types.SetupKeyReusable, time.Hour, nil, 99, userID, false, false)
	require.NoError(t, err)
	f := &birdDropFixture{
		am:        am,
		accountID: account.Id,
		alpha:     addPeerToAccount(t, am, account.Id, key.Key),
		beta:      addPeerToAccount(t, am, account.Id, key.Key),
		outsider:  addPeerToAccount(t, am, account.Id, key.Key),
		group:     "transfer",
	}
	require.NoError(t, am.CreateGroup(ctx, account.Id, userID, &types.Group{
		ID: f.group, Name: "transfer", Issued: types.GroupIssuedAPI, Peers: []string{f.alpha.ID, f.beta.ID},
	}))

	f.settings, err = birddrop.NewManager(am.Store, am.eventStore, am.permissionsManager, am)
	require.NoError(t, err)
	am.OnGroupsDeleted(f.settings.GroupsDeleted)
	return f
}

func (f *birdDropFixture) birdDropReach(t *testing.T, from, to *nbpeer.Peer) bool {
	t.Helper()
	return f.reachOnPort(t, from, to, BirdDropPort)
}

func (f *birdDropFixture) reachOnPort(t *testing.T, from, to *nbpeer.Peer, port int) bool {
	t.Helper()
	ctx := context.Background()
	synced, notValid, _, _, err := f.am.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: from.Key, Meta: from.Meta}, f.accountID)
	require.NoError(t, err)
	nm, _, _, err := f.am.networkMapController.GetValidatedPeerWithMap(ctx, notValid, f.accountID, synced.ID)
	require.NoError(t, err)
	for _, rule := range nm.FirewallRules {
		if rule.PeerIP == to.IP.String() && rule.Port == strconv.Itoa(port) && rule.Protocol == string(types.PolicyRuleProtocolTCP) {
			return true
		}
	}
	return false
}

func (f *birdDropFixture) set(t *testing.T, enabled bool, groups ...string) {
	t.Helper()
	_, err := f.settings.Update(context.Background(), f.accountID, userID, enabled, groups)
	require.NoError(t, err)
}

func TestBirdDrop_SettingConnectsGroupWithoutAPolicy(t *testing.T) {
	f := newBirdDropFixture(t)
	require.False(t, f.birdDropReach(t, f.alpha, f.beta), "without a policy the peers cannot reach each other")

	f.set(t, true, f.group)
	assert.True(t, f.birdDropReach(t, f.alpha, f.beta), "enabling BirdDrop connects the group on the BirdDrop port")
	assert.True(t, f.birdDropReach(t, f.beta, f.alpha), "in both directions")
	assert.False(t, f.birdDropReach(t, f.alpha, f.outsider), "peers outside the allowed groups stay unreachable")
	assert.True(t, f.reachOnPort(t, f.alpha, f.beta, BirdDropLinkPort), "the link port opens with the group")
	assert.False(t, f.reachOnPort(t, f.alpha, f.outsider, BirdDropLinkPort), "but not to other peers")

	f.set(t, false)
	assert.False(t, f.birdDropReach(t, f.alpha, f.beta), "disabling BirdDrop removes the connection")
}

func TestBirdDrop_EachGroupIsSeparate(t *testing.T) {
	f := newBirdDropFixture(t)
	ctx := context.Background()
	require.NoError(t, f.am.CreateGroup(ctx, f.accountID, userID, &types.Group{
		ID: "other", Name: "other", Issued: types.GroupIssuedAPI, Peers: []string{f.outsider.ID},
	}))

	f.set(t, true, f.group, "other")
	assert.True(t, f.birdDropReach(t, f.alpha, f.beta), "peers in the same group reach each other")
	assert.False(t, f.birdDropReach(t, f.alpha, f.outsider), "a peer cannot reach another allowed group")
	assert.False(t, f.birdDropReach(t, f.outsider, f.alpha), "in either direction")

	require.NoError(t, f.am.GroupAddPeer(ctx, f.accountID, "other", f.beta.ID))
	assert.True(t, f.birdDropReach(t, f.beta, f.outsider), "a peer in both groups reaches both")
	f.set(t, true, f.group)
	assert.False(t, f.birdDropReach(t, f.beta, f.outsider), "a removed group loses its rule")
	assert.True(t, f.birdDropReach(t, f.alpha, f.beta), "the remaining group still works")
}

func TestBirdDrop_ReapplySplitsAnOlderMergedRule(t *testing.T) {
	f := newBirdDropFixture(t)
	ctx := context.Background()
	require.NoError(t, f.am.CreateGroup(ctx, f.accountID, userID, &types.Group{
		ID: "other", Name: "other", Issued: types.GroupIssuedAPI, Peers: []string{f.outsider.ID},
	}))
	f.set(t, true, f.group, "other")

	id := ManagedBirdDropPolicyID(f.accountID)
	merged := birdDropPolicy(f.accountID, id, []string{f.group, "other"})
	merged.Rules = []*types.PolicyRule{merged.Rules[0]}
	merged.Rules[0].ID = id
	merged.Rules[0].Sources = []string{f.group, "other"}
	merged.Rules[0].Destinations = []string{f.group, "other"}
	require.NoError(t, f.am.Store.DeletePolicy(ctx, f.accountID, id))
	require.NoError(t, f.am.Store.CreatePolicy(ctx, merged))
	require.True(t, f.birdDropReach(t, f.alpha, f.outsider), "the merged rule joins the groups")

	f.settings.ReapplyAll(ctx)
	assert.False(t, f.birdDropReach(t, f.alpha, f.outsider), "reapplying splits the groups")
	assert.True(t, f.birdDropReach(t, f.alpha, f.beta), "and keeps each group connected")
}

func TestBirdDrop_ManagedPolicyIsHidden(t *testing.T) {
	f := newBirdDropFixture(t)
	ctx := context.Background()
	f.set(t, true, f.group)
	id := ManagedBirdDropPolicyID(f.accountID)

	policies, err := f.am.ListPolicies(ctx, f.accountID, userID)
	require.NoError(t, err)
	assert.Empty(t, policies, "the managed policy is not listed")

	_, err = f.am.GetPolicy(ctx, f.accountID, id, userID)
	assert.Equal(t, status.NotFound, statusType(err), "the managed policy cannot be read through the policy API")
	assert.Equal(t, status.NotFound, statusType(f.am.DeletePolicy(ctx, f.accountID, id, userID)),
		"the managed policy cannot be deleted through the policy API")
	_, err = f.am.SavePolicy(ctx, f.accountID, userID, &types.Policy{ID: id, Name: "hijack", Enabled: true}, false)
	assert.Equal(t, status.NotFound, statusType(err), "the managed policy cannot be overwritten through the policy API")
	assert.True(t, f.birdDropReach(t, f.alpha, f.beta), "and it still applies")
}

func TestBirdDrop_PeerDecision(t *testing.T) {
	f := newBirdDropFixture(t)
	assert.False(t, f.settings.Config(f.alpha.ID, []string{f.group}).GetAllowed(), "off by default")

	f.set(t, true, f.group)
	assert.True(t, f.settings.Config(f.alpha.ID, []string{f.group}).GetAllowed(), "peers in an allowed group may use BirdDrop")
	assert.False(t, f.settings.Config(f.outsider.ID, nil).GetAllowed(), "other peers may not")
	assert.False(t, f.settings.Config("no-such-peer", []string{f.group}).GetAllowed(), "an unknown peer is refused")
}

func TestBirdDrop_EnablingNeedsAGroup(t *testing.T) {
	f := newBirdDropFixture(t)
	ctx := context.Background()
	_, err := f.settings.Update(ctx, f.accountID, userID, true, nil)
	assert.Equal(t, status.InvalidArgument, statusType(err))
	_, err = f.settings.Update(ctx, f.accountID, userID, true, []string{"no-such-group"})
	assert.Error(t, err, "groups must exist")
}

func TestBirdDrop_DeletingGroupsPrunesTheSetting(t *testing.T) {
	f := newBirdDropFixture(t)
	ctx := context.Background()
	require.NoError(t, f.am.CreateGroup(ctx, f.accountID, userID, &types.Group{
		ID: "extra", Name: "extra", Issued: types.GroupIssuedAPI, Peers: []string{f.outsider.ID},
	}))
	f.set(t, true, f.group, "extra")

	require.NoError(t, f.am.DeleteGroup(ctx, f.accountID, userID, "extra"), "a group BirdDrop uses can still be deleted")
	s, err := f.settings.Get(ctx, f.accountID, userID)
	require.NoError(t, err)
	assert.True(t, s.Enabled)
	assert.Equal(t, []string{f.group}, s.Groups, "the deleted group is removed from the allowed groups")
	assert.True(t, f.birdDropReach(t, f.alpha, f.beta))

	require.NoError(t, f.am.DeleteGroup(ctx, f.accountID, userID, f.group), "deleting the last allowed group also works")
	s, err = f.settings.Get(ctx, f.accountID, userID)
	require.NoError(t, err)
	assert.False(t, s.Enabled, "with no allowed group left BirdDrop turns off")
	assert.Empty(t, s.Groups)
	assert.False(t, f.birdDropReach(t, f.alpha, f.beta), "and its policy is gone")
}

func statusType(err error) status.Type {
	if s, ok := status.FromError(err); ok {
		return s.Type()
	}
	return 0
}
