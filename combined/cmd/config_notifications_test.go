package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
)

func TestNotificationsConfigReachesManagement(t *testing.T) {
	clearCombinedConfigEnvironment(t)
	t.Setenv(envSMTPPassword, "from-env")
	path := writeCombinedConfig(t, "config.yaml", `server:
  exposedAddress: "https://netbird.example.com:443"
  authSecret: "secret"
  dataDir: "/tmp/netbird"
  store:
    encryptionKey: "a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U="
  notifications:
    smtp:
      host: "smtp.example.com"
      port: 587
      username: "netbird"
      password: "from-file"
      from: "NetBird <netbird@example.com>"
      security: "starttls"
`)
	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	mgmt, err := cfg.ToManagementConfig()
	require.NoError(t, err)

	assert.Equal(t, nbconfig.SMTPConfig{
		Host: "smtp.example.com", Port: 587, Username: "netbird", Password: "from-env",
		From: "NetBird <netbird@example.com>", Security: "starttls",
	}, mgmt.Notifications.SMTP)
}
