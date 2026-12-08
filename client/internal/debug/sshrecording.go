package debug

import (
	"github.com/netbirdio/netbird/client/anonymize"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

func maskSSHRecording(config *mgmProto.NetbirdConfig) {
	if config.SshRecording == nil {
		return
	}
	if config.SshRecording.TokenPayload != "" {
		config.SshRecording.TokenPayload = maskedValue
	}
	if config.SshRecording.TokenSignature != "" {
		config.SshRecording.TokenSignature = maskedValue
	}
}

func anonymizeSSHRecording(config *mgmProto.NetbirdConfig, anonymizer *anonymize.Anonymizer) {
	if config.SshRecording == nil {
		return
	}
	if config.SshRecording.Url != "" {
		config.SshRecording.Url = anonymizer.AnonymizeURI(config.SshRecording.Url)
	}
	if config.SshRecording.TokenPayload != "" {
		config.SshRecording.TokenPayload = "ssh-recording-token-payload-placeholder"
	}
	if config.SshRecording.TokenSignature != "" {
		config.SshRecording.TokenSignature = "ssh-recording-token-signature-placeholder"
	}
}
