package trafficevents

import (
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/netbirdio/netbird/management/internals/modules/peertoken"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/proto"
)

const flowInterval = 10 * time.Second

type FlowConfigProvider struct {
	url    string
	signer *peertoken.Signer
}

func (p *FlowConfigProvider) FlowConfig(peerID string, peerGroups []string, extra *types.ExtraSettings) *proto.FlowConfig {
	if p == nil || p.url == "" || extra == nil {
		return nil
	}

	cfg := &proto.FlowConfig{Interval: durationpb.New(flowInterval)}
	if !loggingEnabledFor(extra, peerGroups) {
		return cfg
	}

	payload, signature, err := p.signer.Issue(peerID)
	if err != nil {
		log.Errorf("failed to issue traffic events token for peer %s: %v", peerID, err)
		return cfg
	}
	cfg.Enabled = true
	cfg.Url = p.url
	cfg.TokenPayload = payload
	cfg.TokenSignature = signature
	cfg.Counters = extra.FlowPacketCounterEnabled
	cfg.ExitNodeCollection = extra.FlowENCollectionEnabled
	cfg.DnsCollection = extra.FlowDnsCollectionEnabled
	return cfg
}
