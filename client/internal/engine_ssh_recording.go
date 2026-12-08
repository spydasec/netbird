package internal

import (
	log "github.com/sirupsen/logrus"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	sshauth "github.com/netbirdio/netbird/shared/sessionauth"
)

func (e *Engine) applyRecordingTarget(cfg *sshauth.Config) {
	cfg.RecorderAddr, cfg.RecorderToken, cfg.RequireRecording = "", "", false

	rec := e.sshRecording.Load()
	if rec == nil || !rec.GetRequired() {
		return
	}
	cfg.RequireRecording = true
	if rec.GetUrl() != "" && rec.GetTokenPayload() != "" && rec.GetTokenSignature() != "" {
		cfg.RecorderAddr = rec.GetUrl()
		cfg.RecorderToken = "Bearer " + rec.GetTokenSignature() + "." + rec.GetTokenPayload()
	}
}

func (e *Engine) updateSSHRecording(rec *mgmProto.SSHRecordingConfig) {
	e.sshRecording.Store(rec)
	if e.sshServer == nil {
		return
	}
	cfg := e.sshServer.AuthConfig()
	if cfg == nil {
		cfg = &sshauth.Config{BannerDisabled: e.config.DisableRecorderBanner}
	}
	e.applyRecordingTarget(cfg)
	e.sshServer.UpdateSSHAuth(cfg)
	log.Infof("SSH session recording required by management: %t", rec.GetRequired())
}
