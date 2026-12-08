package internal

import (
	"testing"

	"github.com/stretchr/testify/assert"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	sshauth "github.com/netbirdio/netbird/shared/sessionauth"
)

func TestRecordingTarget(t *testing.T) {
	newEngine := func(localRecorder string) *Engine {
		return &Engine{config: &EngineConfig{ServerSSHAllowed: true, SSHSessionRecorder: localRecorder}}
	}
	target := func(e *Engine) *sshauth.Config {
		cfg := &sshauth.Config{}
		e.applyRecordingTarget(cfg)
		return cfg
	}

	e := newEngine("100.64.0.9")
	assert.Equal(t, "100.64.0.9:22023", target(e).RecorderAddr, "without a management decision the local recorder applies")

	e.sshRecording.Store(&mgmProto.SSHRecordingConfig{
		Required: true, Url: "https://netbird.example.com:443", TokenPayload: "p", TokenSignature: "s",
	})
	cfg := target(e)
	assert.Equal(t, "https://netbird.example.com:443", cfg.RecorderAddr, "management's requirement wins")
	assert.Equal(t, "Bearer s.p", cfg.RecorderToken)
	assert.True(t, cfg.RequireRecording)

	e.sshRecording.Store(&mgmProto.SSHRecordingConfig{Required: true})
	cfg = target(e)
	assert.Empty(t, cfg.RecorderAddr, "no address to record to")
	assert.True(t, cfg.RequireRecording, "but recording stays required, so sessions are refused")

	e.sshRecording.Store(&mgmProto.SSHRecordingConfig{})
	assert.Equal(t, "100.64.0.9:22023", target(e).RecorderAddr, "when management does not require it, the local recorder still applies")

	assert.Empty(t, target(newEngine("")).RecorderAddr, "nothing configured means no recording")
}
