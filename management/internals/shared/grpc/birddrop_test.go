package grpc

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/shared/management/proto"
)

type fakeBirdDrop struct{ checked, configured []string }

func (f *fakeBirdDrop) Config(peerID string, _ []string) *proto.BirdDropConfig {
	f.configured = append(f.configured, peerID)
	return &proto.BirdDropConfig{Allowed: true}
}

func (f *fakeBirdDrop) CheckDecision(peerID string, _ []string) {
	f.checked = append(f.checked, peerID)
}

func TestApplyBirdDropConfig_NetworkMapUpdateChecksTheDecision(t *testing.T) {
	prev := birdDropProvider.Load()
	t.Cleanup(func() { birdDropProvider.Store(prev) })
	f := &fakeBirdDrop{}
	SetBirdDropConfigProvider(f)

	applyBirdDropConfig("peer-1", nil, nil)
	assert.Equal(t, []string{"peer-1"}, f.checked, "an update without a NetbirdConfig checks whether the decision went stale")
	assert.Empty(t, f.configured)

	cfg := &proto.NetbirdConfig{}
	applyBirdDropConfig("peer-1", nil, cfg)
	assert.True(t, cfg.GetBirddrop().GetAllowed(), "a full config carries the decision")
	assert.Len(t, f.checked, 1, "a full config needs no separate check")
}
