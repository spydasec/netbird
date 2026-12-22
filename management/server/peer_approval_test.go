package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator/validator"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

func newPeerApprovalManager(t *testing.T) (*DefaultAccountManager, *types.Account, *types.SetupKey) {
	t.Helper()
	ctx := context.Background()

	v, err := validator.NewIntegratedValidator(ctx, nil, nil, nil, nil)
	require.NoError(t, err)
	manager, _, _ := createManagerWithNetworkMapStoreAndValidator(t, v)

	account, err := createAccount(manager, "peer_approval", userID, "")
	require.NoError(t, err)
	account.Settings.PeerLoginExpirationEnabled = false
	require.NoError(t, manager.Store.SaveAccountSettings(ctx, account.Id, account.Settings))

	setupKey, err := manager.CreateSetupKey(ctx, account.Id, "approval-key", types.SetupKeyReusable, time.Hour, nil, 999, userID, false, false)
	require.NoError(t, err)
	return manager, account, setupKey
}

func setPeerApproval(t *testing.T, manager *DefaultAccountManager, accountID string, enabled bool) {
	t.Helper()
	ctx := context.Background()
	settings, err := manager.Store.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	require.NoError(t, err)
	if settings.Extra == nil {
		settings.Extra = &types.ExtraSettings{}
	}
	settings.Extra.PeerApprovalEnabled = enabled
	_, err = manager.UpdateAccountSettings(ctx, accountID, userID, settings)
	require.NoError(t, err)
}

func storedPeer(t *testing.T, manager *DefaultAccountManager, accountID, peerID string) *nbpeer.Peer {
	t.Helper()
	p, err := manager.Store.GetPeerByID(context.Background(), store.LockingStrengthNone, accountID, peerID)
	require.NoError(t, err)
	return p
}

func visiblePeers(t *testing.T, manager *DefaultAccountManager, accountID string, p *nbpeer.Peer) []string {
	t.Helper()
	ctx := context.Background()
	synced, notValid, _, _, err := manager.SyncPeer(ctx, types.PeerSync{WireGuardPubKey: p.Key, Meta: p.Meta}, accountID)
	require.NoError(t, err)
	networkMap, _, _, err := manager.networkMapController.GetValidatedPeerWithMap(ctx, notValid, accountID, synced.ID)
	require.NoError(t, err)
	var ids []string
	for _, rp := range networkMap.Peers {
		ids = append(ids, rp.ID)
	}
	for _, rp := range networkMap.OfflinePeers {
		ids = append(ids, rp.ID)
	}
	return ids
}

func approvePeer(t *testing.T, manager *DefaultAccountManager, accountID, peerID string, requiresApproval bool) {
	t.Helper()
	update := storedPeer(t, manager, accountID, peerID).Copy()
	update.Status = &nbpeer.PeerStatus{RequiresApproval: requiresApproval}
	_, err := manager.UpdatePeer(context.Background(), accountID, userID, update)
	require.NoError(t, err)
}

func TestPeerApproval_PendingPeerIsIsolatedUntilApproved(t *testing.T) {
	manager, account, setupKey := newPeerApprovalManager(t)
	ctx := context.Background()

	existing := addPeerToAccount(t, manager, account.Id, setupKey.Key)
	setPeerApproval(t, manager, account.Id, true)

	assert.False(t, storedPeer(t, manager, account.Id, existing.ID).Status.RequiresApproval,
		"peers added before approval was enabled stay approved")

	pending := addPeerToAccount(t, manager, account.Id, setupKey.Key)
	require.True(t, storedPeer(t, manager, account.Id, pending.ID).Status.RequiresApproval,
		"a peer added while approval is enabled must be pending")

	assert.NotContains(t, visiblePeers(t, manager, account.Id, existing), pending.ID,
		"approved peers must not see a pending peer")
	assert.Empty(t, visiblePeers(t, manager, account.Id, pending), "a pending peer must get an empty network map")

	valid, _, err := manager.GetValidatedPeers(ctx, account.Id)
	require.NoError(t, err)
	assert.NotContains(t, valid, pending.ID, "the API must report the pending peer as needing approval")
	assert.Contains(t, valid, existing.ID, "the approved peer stays valid")

	approvePeer(t, manager, account.Id, pending.ID, false)

	assert.False(t, storedPeer(t, manager, account.Id, pending.ID).Status.RequiresApproval, "approval must be persisted")
	assert.Contains(t, visiblePeers(t, manager, account.Id, existing), pending.ID, "an approved peer joins the network")
	assert.Contains(t, visiblePeers(t, manager, account.Id, pending), existing.ID, "an approved peer receives its network map")
}

func TestPeerApproval_UpdateCannotMakePeerPendingAgain(t *testing.T) {
	manager, account, setupKey := newPeerApprovalManager(t)
	setPeerApproval(t, manager, account.Id, true)

	pending := addPeerToAccount(t, manager, account.Id, setupKey.Key)
	approvePeer(t, manager, account.Id, pending.ID, false)
	approvePeer(t, manager, account.Id, pending.ID, true)

	assert.False(t, storedPeer(t, manager, account.Id, pending.ID).Status.RequiresApproval,
		"an update must not put an approved peer back into pending")
}

func TestPeerApproval_DisabledSettingAddsPeersApproved(t *testing.T) {
	manager, account, setupKey := newPeerApprovalManager(t)

	p := addPeerToAccount(t, manager, account.Id, setupKey.Key)
	assert.False(t, storedPeer(t, manager, account.Id, p.ID).Status.RequiresApproval,
		"without peer approval new peers join immediately")
}

func TestPeerApproval_TurningOffApprovesPendingPeers(t *testing.T) {
	manager, account, setupKey := newPeerApprovalManager(t)
	existing := addPeerToAccount(t, manager, account.Id, setupKey.Key)
	setPeerApproval(t, manager, account.Id, true)
	pending := addPeerToAccount(t, manager, account.Id, setupKey.Key)

	setPeerApproval(t, manager, account.Id, false)

	assert.False(t, storedPeer(t, manager, account.Id, pending.ID).Status.RequiresApproval,
		"disabling peer approval approves pending peers")
	assert.Contains(t, visiblePeers(t, manager, account.Id, existing), pending.ID,
		"peers approved by disabling the setting join the network")
}

func TestPeerApproval_TemporaryPeerIsNeverPending(t *testing.T) {
	manager, account, _ := newPeerApprovalManager(t)
	setPeerApproval(t, manager, account.Id, true)

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	p, _, _, _, err := manager.AddPeer(context.Background(), account.Id, "", userID, &nbpeer.Peer{
		Key:  key.PublicKey().String(),
		Meta: nbpeer.PeerSystemMeta{Hostname: "browser-client"},
	}, true)
	require.NoError(t, err)

	assert.False(t, storedPeer(t, manager, account.Id, p.ID).Status.RequiresApproval,
		"temporary peers created by NetBird (browser clients) must not wait for approval")
}
