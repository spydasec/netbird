package server

import (
	"context"
	"errors"
)

type GroupDeleteGuard func(ctx context.Context, accountID, groupID string) (string, error)

func (am *DefaultAccountManager) OnGroupDelete(guard GroupDeleteGuard) {
	am.groupDeleteGuards = append(am.groupDeleteGuards, guard)
}

func (am *DefaultAccountManager) unguardedGroups(ctx context.Context, accountID string, groupIDs []string) ([]string, []error) {
	var allowed []string
	var errs []error
	for _, id := range groupIDs {
		if err := am.checkGroupDeleteGuards(ctx, accountID, id); err != nil {
			errs = append(errs, err)
			continue
		}
		allowed = append(allowed, id)
	}
	return allowed, errs
}

func withGuardErrors(guardErrs []error, err error) error {
	if len(guardErrs) == 0 {
		return err
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return errors.Join(append(guardErrs, joined.Unwrap()...)...)
	}
	return errors.Join(append(guardErrs, err)...)
}

func (am *DefaultAccountManager) checkGroupDeleteGuards(ctx context.Context, accountID, groupID string) error {
	for _, guard := range am.groupDeleteGuards {
		setting, err := guard(ctx, accountID, groupID)
		if err != nil {
			return err
		}
		if setting != "" {
			return &GroupLinkError{"settings", setting}
		}
	}
	return nil
}
