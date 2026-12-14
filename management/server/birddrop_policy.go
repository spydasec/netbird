package server

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/netbirdio/netbird/management/server/affectedpeers"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	managedBirdDropPolicyPrefix = "birddrop-"
	// BirdDropPort is the overlay port the BirdDrop endpoint listens on (client/birddrop.DefaultPort).
	BirdDropPort = 47474
	// BirdDropLinkPort is where the desktop app serves Bird Drop links to browsers.
	BirdDropLinkPort = 47475
	// birdDropPolicyName also names the policy in errors, such as deleting a group it uses.
	birdDropPolicyName = "BirdDrop (Settings > Clients)"
)

func ManagedBirdDropPolicyID(accountID string) string {
	return managedBirdDropPolicyPrefix + accountID
}

func isManagedPolicyID(id string) bool {
	return strings.HasPrefix(id, managedBirdDropPolicyPrefix)
}

func withoutManagedPolicies(policies []*types.Policy) []*types.Policy {
	visible := make([]*types.Policy, 0, len(policies))
	for _, p := range policies {
		if !isManagedPolicyID(p.ID) {
			visible = append(visible, p)
		}
	}
	return visible
}

func (am *DefaultAccountManager) SyncBirdDropPolicy(ctx context.Context, accountID string, enabled bool, groups []string) error {
	id := ManagedBirdDropPolicyID(accountID)
	var change affectedpeers.Change
	var snap *affectedpeers.Snapshot

	err := am.Store.ExecuteInTransaction(ctx, func(tx store.Store) error {
		existing, err := tx.GetPolicyByID(ctx, store.LockingStrengthUpdate, accountID, id)
		var sErr *status.Error
		if err != nil && !(errors.As(err, &sErr) && sErr.Type() == status.NotFound) {
			return err
		}
		if err != nil {
			existing = nil
		}

		if !enabled {
			if existing == nil {
				return nil
			}
			change = affectedpeers.Change{Policies: []*types.Policy{existing}}
			if snap, err = affectedpeers.Load(ctx, tx, accountID, change); err != nil {
				return err
			}
			if err = tx.DeletePolicy(ctx, accountID, id); err != nil {
				return err
			}
			return tx.IncrementNetworkSerial(ctx, accountID)
		}

		found, err := tx.GetGroupsByIDs(ctx, store.LockingStrengthNone, accountID, groups)
		if err != nil {
			return err
		}
		if len(groups) == 0 || len(found) != len(groups) {
			return status.Errorf(status.InvalidArgument, "BirdDrop needs at least one existing group")
		}

		policy := birdDropPolicy(accountID, id, groups)
		if existing != nil && policy.Equal(existing) {
			return nil
		}
		if existing == nil {
			err = tx.CreatePolicy(ctx, policy)
			change = affectedpeers.Change{Policies: []*types.Policy{policy}}
		} else {
			if err = tx.DeletePolicy(ctx, accountID, id); err == nil {
				err = tx.CreatePolicy(ctx, policy)
			}
			change = affectedpeers.Change{Policies: []*types.Policy{existing, policy}}
		}
		if err != nil {
			return err
		}
		if snap, err = affectedpeers.Load(ctx, tx, accountID, change); err != nil {
			return err
		}
		return tx.IncrementNetworkSerial(ctx, accountID)
	})
	if err != nil || snap == nil {
		return err
	}

	am.ExpandAndUpdateAffected(ctx, accountID, snap, change, types.UpdateReason{Resource: types.UpdateResourcePolicy, Operation: types.UpdateOperationUpdate})
	return nil
}

func birdDropPolicy(accountID, id string, groups []string) *types.Policy {
	rules := make([]*types.PolicyRule, 0, len(groups))
	for _, g := range groups {
		rules = append(rules, &types.PolicyRule{
			ID:            id + "-" + g,
			PolicyID:      id,
			Name:          birdDropPolicyName,
			Enabled:       true,
			Action:        types.PolicyTrafficActionAccept,
			Bidirectional: true,
			Protocol:      types.PolicyRuleProtocolTCP,
			Ports:         []string{strconv.Itoa(BirdDropPort), strconv.Itoa(BirdDropLinkPort)},
			Sources:       []string{g},
			Destinations:  []string{g},
		})
	}
	return &types.Policy{
		ID:          id,
		PublicID:    id,
		AccountID:   accountID,
		Name:        birdDropPolicyName,
		Description: "Managed by the BirdDrop setting.",
		Enabled:     true,
		Rules:       rules,
	}
}

func (am *DefaultAccountManager) OnGroupsDeleted(fn func(ctx context.Context, accountID string, groupIDs []string)) {
	am.groupsDeletedHooks = append(am.groupsDeletedHooks, fn)
}

func (am *DefaultAccountManager) runGroupsDeletedHooks(ctx context.Context, accountID string, groupIDs []string) {
	if len(groupIDs) == 0 {
		return
	}
	for _, fn := range am.groupsDeletedHooks {
		fn(ctx, accountID, groupIDs)
	}
}
