package internal

import (
	"testing"

	"github.com/stretchr/testify/assert"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	sshauth "github.com/netbirdio/netbird/shared/sessionauth"
)

func TestRecordingTarget(t *testing.T) {
	e := &Engine{config: &EngineConfig{ServerSSHAllowed: true}}
	target := func() *sshauth.Config {
		cfg := &sshauth.Config{}
		e.applyRecordingTarget(cfg)
		return cfg
	}

	cfg := target()
	assert.False(t, cfg.RequireRecording, "without a management decision nothing is recorded")
	assert.Empty(t, cfg.RecorderAddr)

	e.sshRecording.Store(&mgmProto.SSHRecordingConfig{
		Required: true, Url: "https://netbird.example.com:443", TokenPayload: "p", TokenSignature: "s",
	})
	cfg = target()
	assert.Equal(t, "https://netbird.example.com:443", cfg.RecorderAddr)
	assert.Equal(t, "Bearer s.p", cfg.RecorderToken)
	assert.True(t, cfg.RequireRecording)

	e.sshRecording.Store(&mgmProto.SSHRecordingConfig{Required: true})
	cfg = target()
	assert.Empty(t, cfg.RecorderAddr, "no address to record to")
	assert.True(t, cfg.RequireRecording, "but recording stays required, so sessions are refused")

	e.sshRecording.Store(&mgmProto.SSHRecordingConfig{})
	assert.False(t, target().RequireRecording, "management turned recording off")
}
