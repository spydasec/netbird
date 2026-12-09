package cmd

import nbconfig "github.com/netbirdio/netbird/management/internals/server/config"

const envSMTPPassword = "NB_SMTP_PASSWORD" //nolint:gosec // env var name, not a credential

type NotificationsConfig struct {
	SMTP SMTPConfig `yaml:"smtp"`
}

type SMTPConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	From     string `yaml:"from"`
	// Security is starttls (default), tls, or none.
	Security string `yaml:"security"`
}

func (n NotificationsConfig) toManagement() nbconfig.NotificationsConfig {
	return nbconfig.NotificationsConfig{SMTP: nbconfig.SMTPConfig{
		Host:     n.SMTP.Host,
		Port:     n.SMTP.Port,
		Username: n.SMTP.Username,
		Password: n.SMTP.Password,
		From:     n.SMTP.From,
		Security: n.SMTP.Security,
	}}
}
