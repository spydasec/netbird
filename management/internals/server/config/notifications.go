package config

type NotificationsConfig struct {
	SMTP SMTPConfig
}

type SMTPConfig struct {
	Host string
	// Port defaults to 587, or 465 with Security "tls".
	Port     int
	Username string
	Password string
	// From is the sender, such as "NetBird <netbird@example.com>".
	From string
	// Security is "starttls" (the default), "tls" for implicit TLS, or "none" for a
	// relay on a trusted network, which cannot be given credentials.
	Security string
}
