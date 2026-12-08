package grpc

import (
	"sync/atomic"

	"github.com/netbirdio/netbird/shared/management/proto"
)

type SSHRecordingConfigProvider interface {
	Config(peerID string, peerGroups []string) *proto.SSHRecordingConfig
}

type sshRecordingProviderHolder struct {
	provider SSHRecordingConfigProvider
}

var sshRecordingProvider atomic.Pointer[sshRecordingProviderHolder]

func SetSSHRecordingConfigProvider(p SSHRecordingConfigProvider) {
	sshRecordingProvider.Store(&sshRecordingProviderHolder{provider: p})
}

func applySSHRecordingConfig(peerID string, peerGroups []string, cfg *proto.NetbirdConfig) {
	holder := sshRecordingProvider.Load()
	if cfg == nil || holder == nil || holder.provider == nil {
		return
	}
	if rec := holder.provider.Config(peerID, peerGroups); rec != nil {
		cfg.SshRecording = rec
	}
}
