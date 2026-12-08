package grpc

import (
	"context"
	"sync/atomic"

	integrationsConfig "github.com/netbirdio/management-integrations/integrations/config"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/proto"
)

type FlowConfigProvider interface {
	FlowConfig(peerID string, peerGroups []string, extra *types.ExtraSettings) *proto.FlowConfig
}

type flowConfigProviderHolder struct {
	provider FlowConfigProvider
}

var flowConfigProvider atomic.Pointer[flowConfigProviderHolder]

func SetFlowConfigProvider(p FlowConfigProvider) {
	flowConfigProvider.Store(&flowConfigProviderHolder{provider: p})
}

func extendNetBirdConfig(peerID string, peerGroups []string, cfg *proto.NetbirdConfig, extra *types.ExtraSettings) *proto.NetbirdConfig {
	cfg = integrationsConfig.ExtendNetBirdConfig(peerID, peerGroups, cfg, extra)
	applyBirdDropConfig(peerID, peerGroups, cfg)
	applySSHRecordingConfig(peerID, peerGroups, cfg)
	holder := flowConfigProvider.Load()
	if cfg == nil || holder == nil || holder.provider == nil {
		return cfg
	}
	if flow := holder.provider.FlowConfig(peerID, peerGroups, extra); flow != nil {
		cfg.Flow = flow
	}
	return cfg
}

// PushNetbirdConfig sends a connected peer a fresh NetbirdConfig, the same update as the
// periodic credentials refresh, so a settings change reaches it without waiting for one.
// A partial config is not an option: the client treats a missing auth token as withdrawn.
func (m *TimeBasedAuthSecretsManager) PushNetbirdConfig(ctx context.Context, accountID string, peer *nbpeer.Peer) {
	keys := peerAuthKeys(peer)
	switch {
	case m.turnCfg != nil && m.turnCfg.TimeBasedCredentials:
		m.pushNewTURNAndRelayTokens(ctx, accountID, peer.ID, keys)
	case m.relayCfg != nil:
		m.pushNewRelayTokens(ctx, accountID, peer.ID, keys)
	case m.peerAuth != nil && keys.AuthPubKey != "":
		m.pushNewAuthToken(ctx, accountID, peer.ID, keys)
	}
}
