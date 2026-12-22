package server

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

func TestDeleteGroups_RespectsGuards(t *testing.T) {
	am, _, _ := createManagerWithNetworkMapStore(t)
	manager, account, err := initTestGroupAccount(am)
	require.NoError(t, err)
	ctx := context.Background()

	var groups []*types.Group
	for _, id := range []string{"recorded", "broken", "free"} {
		groups = append(groups, &types.Group{ID: id, AccountID: account.Id, Name: id, Issued: types.GroupIssuedAPI})
	}
	require.NoError(t, manager.CreateGroups(ctx, account.Id, groupAdminUserID, groups))

	manager.OnGroupDelete(func(_ context.Context, _, groupID string) (string, error) {
		switch groupID {
		case "recorded":
			return "SSH session recording", nil
		case "broken":
			return "", errors.New("settings unavailable")
		}
		return "", nil
	})

	err = manager.DeleteGroups(ctx, account.Id, groupAdminUserID, []string{"recorded", "broken", "free"})
	var linkErr *GroupLinkError
	require.ErrorAs(t, err, &linkErr)
	assert.Equal(t, "SSH session recording", linkErr.Name, "the refusal names the setting")
	assert.ErrorContains(t, err, "settings unavailable")

	for id, wantKept := range map[string]bool{"recorded": true, "broken": true, "free": false} {
		_, err := manager.Store.GetGroupByID(ctx, store.LockingStrengthNone, account.Id, id)
		assert.Equal(t, wantKept, err == nil, "group %s kept=%t", id, wantKept)
	}
}
