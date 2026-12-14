package types

import "strings"

// ManagedBirdDropPolicyPrefix starts the ID of the policy the Bird Drop setting manages.
const ManagedBirdDropPolicyPrefix = "birddrop-"

// IsManagedBirdDropPolicy reports whether id is a Bird Drop managed policy. Such a policy
// only connects peers, so it never applies to network resources in its groups.
func IsManagedBirdDropPolicy(id string) bool {
	return strings.HasPrefix(id, ManagedBirdDropPolicyPrefix)
}
