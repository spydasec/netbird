package types

import (
	"testing"

	"github.com/stretchr/testify/assert"

	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
)

func TestGetPoliciesForNetworkResource_SkipsBirdDropPolicy(t *testing.T) {
	rule := func(policyID string) *PolicyRule {
		return &PolicyRule{ID: policyID + "-rule", PolicyID: policyID, Enabled: true, Sources: []string{"g"}, Destinations: []string{"g"}}
	}
	account := &Account{
		Groups: map[string]*Group{
			"g": {ID: "g", Resources: []Resource{{ID: "res", Type: ResourceTypeHost}}},
		},
		NetworkResources: []*resourceTypes.NetworkResource{{ID: "res", Enabled: true}},
		Policies: []*Policy{
			{ID: ManagedBirdDropPolicyPrefix + "account", Enabled: true, Rules: []*PolicyRule{rule(ManagedBirdDropPolicyPrefix + "account")}},
			{ID: "regular", Enabled: true, Rules: []*PolicyRule{rule("regular")}},
		},
	}

	policies := account.GetPoliciesForNetworkResource("res")
	ids := make([]string, 0, len(policies))
	for _, p := range policies {
		ids = append(ids, p.ID)
	}
	assert.Equal(t, []string{"regular"}, ids, "only the regular policy applies to the resource")
}
