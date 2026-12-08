package grpc

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/proto"
)

type staticFlowConfig struct{ cfg *proto.FlowConfig }

func (s staticFlowConfig) FlowConfig(string, []string, *types.ExtraSettings) *proto.FlowConfig {
	return s.cfg
}

func TestExtendNetBirdConfig_AddsFlowConfig(t *testing.T) {
	t.Cleanup(func() { flowConfigProvider.Store(nil) })

	assert.Nil(t, extendNetBirdConfig("peer", nil, &proto.NetbirdConfig{}, nil).Flow,
		"without a provider the config has no flow settings")

	want := &proto.FlowConfig{Enabled: true, Url: "https://netbird.example.com:443"}
	SetFlowConfigProvider(staticFlowConfig{cfg: want})
	assert.Equal(t, want, extendNetBirdConfig("peer", nil, &proto.NetbirdConfig{}, nil).Flow,
		"the provider's flow config is sent to the peer")

	SetFlowConfigProvider(staticFlowConfig{})
	existing := &proto.FlowConfig{Url: "kept"}
	assert.Equal(t, existing, extendNetBirdConfig("peer", nil, &proto.NetbirdConfig{Flow: existing}, nil).Flow,
		"a provider returning nil leaves the config as it was")
}
