package grpc

import (
	"sync/atomic"

	"github.com/netbirdio/netbird/shared/management/proto"
)

var birdDropProvider atomic.Pointer[birdDropProviderHolder]

type BirdDropConfigProvider interface {
	Config(peerID string, peerGroups []string) *proto.BirdDropConfig
}

type birdDropProviderHolder struct {
	provider BirdDropConfigProvider
}

func SetBirdDropConfigProvider(p BirdDropConfigProvider) {
	birdDropProvider.Store(&birdDropProviderHolder{provider: p})
}

func applyBirdDropConfig(peerID string, peerGroups []string, cfg *proto.NetbirdConfig) {
	holder := birdDropProvider.Load()
	if cfg == nil || holder == nil || holder.provider == nil {
		return
	}
	cfg.Birddrop = holder.provider.Config(peerID, peerGroups)
}
