package notifications

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
)

const (
	smtpTimeout       = 30 * time.Second
	securitySTARTTLS  = "starttls"
	securityTLS       = "tls"
	securityNone      = "none"
	defaultSMTPPort   = 587
	defaultSMTPSPort  = 465
	maxDetailValueLen = 256
)

type mailer struct {
	host, addr         string
	username, password string
	from               *mail.Address
	security           string
	// rootCAs replaces the system pool in tests.
	rootCAs *x509.CertPool
}

func newMailer(cfg nbconfig.SMTPConfig) (*mailer, error) {
	if cfg.Host == "" {
		return nil, nil //nolint:nilnil // no mail server is a valid setup
	}
	m := &mailer{host: cfg.Host, username: cfg.Username, password: cfg.Password, security: strings.ToLower(cfg.Security)}
	if m.security == "" {
		m.security = securitySTARTTLS
	}
	port := cfg.Port
	switch m.security {
	case securitySTARTTLS, securityNone:
		if port == 0 {
			port = defaultSMTPPort
		}
	case securityTLS:
		if port == 0 {
			port = defaultSMTPSPort
		}
	default:
		return nil, fmt.Errorf("SMTP security must be starttls, tls or none, got %q", cfg.Security)
	}
	if m.security == securityNone && (cfg.Username != "" || cfg.Password != "") {
		return nil, errors.New("SMTP credentials need TLS: set security to starttls or tls")
	}
	from, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("SMTP from address %q: %w", cfg.From, err)
	}
	m.from = from
	m.addr = net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	return m, nil
}

func (m *mailer) send(ctx context.Context, to []string, n *notification) error {
	msg, err := m.message(n)
	if err != nil {
		return permanentError{err}
	}
	c, err := m.connect(ctx)
	if err != nil {
		return err
	}
	defer c.Close()

	if m.username != "" {
		if err := c.Auth(smtp.PlainAuth("", m.username, m.password, m.host)); err != nil {
			return classifySMTP(fmt.Errorf("authenticate: %w", err))
		}
	}
	if err := c.Mail(m.from.Address); err != nil {
		return classifySMTP(fmt.Errorf("MAIL FROM: %w", err))
	}
	accepted := 0
	var rcptErr error
	for _, rcpt := range to {
		err := c.Rcpt(rcpt)
		if err == nil {
			accepted++
			continue
		}
		rcptErr = classifySMTP(fmt.Errorf("RCPT TO: %w", err))
		var permanent permanentError
		if !errors.As(rcptErr, &permanent) {
			return rcptErr
		}
		// One refused address must not cost the other recipients their mail.
		log.Warnf("notifications: mail server refused a recipient: %v", err)
	}
	if accepted == 0 {
		return rcptErr
	}
	w, err := c.Data()
	if err != nil {
		return classifySMTP(fmt.Errorf("DATA: %w", err))
	}
	if _, err := w.Write(msg); err != nil {
		return classifySMTP(fmt.Errorf("write message: %w", err))
	}
	if err := w.Close(); err != nil {
		return classifySMTP(fmt.Errorf("end message: %w", err))
	}
	// The message is accepted; a failed goodbye must not cause a resend.
	if err := c.Quit(); err != nil {
		log.Debugf("notifications: SMTP QUIT: %v", err)
	}
	return nil
}

func (m *mailer) connect(ctx context.Context) (*smtp.Client, error) {
	dialer := &net.Dialer{Timeout: smtpTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", m.addr)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", m.addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(smtpTimeout))
	tlsConfig := &tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12, RootCAs: m.rootCAs}
	if m.security == securityTLS {
		tc := tls.Client(conn, tlsConfig)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS with %s: %w", m.addr, err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		_ = conn.Close()
		return nil, classifySMTP(fmt.Errorf("SMTP greeting: %w", err))
	}
	// Some servers refuse the default "localhost" greeting.
	if err := c.Hello(m.fromDomain()); err != nil {
		_ = c.Close()
		return nil, classifySMTP(fmt.Errorf("EHLO: %w", err))
	}
	if m.security != securitySTARTTLS {
		return c, nil
	}
	if ok, _ := c.Extension("STARTTLS"); !ok {
		_ = c.Close()
		return nil, permanentError{fmt.Errorf("%s does not offer STARTTLS", m.addr)}
	}
	if err := c.StartTLS(tlsConfig); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("STARTTLS with %s: %w", m.addr, err)
	}
	return c, nil
}

func classifySMTP(err error) error {
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) && tpErr.Code >= 500 {
		return permanentError{err}
	}
	return err
}

func (m *mailer) message(n *notification) ([]byte, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("message id: %w", err)
	}
	domain := m.fromDomain()

	var b bytes.Buffer
	header := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	header("From", m.from.String())
	header("To", "undisclosed-recipients:;")
	header("Subject", mime.QEncoding.Encode("utf-8", "[NetBird] "+n.eventType.Description()))
	header("Date", time.Now().Format(time.RFC1123Z))
	header("Message-ID", "<"+hex.EncodeToString(id)+"@"+domain+">")
	header("Auto-Submitted", "auto-generated")
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")

	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(n.emailBody())); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func (m *mailer) fromDomain() string {
	return m.from.Address[strings.LastIndex(m.from.Address, "@")+1:]
}

func (n *notification) emailBody() string {
	var b strings.Builder
	b.WriteString(n.eventType.Description() + "\r\n\r\n")
	for _, line := range n.details() {
		b.WriteString(line[0] + ": " + bodyValue(line[1]) + "\r\n")
	}
	b.WriteString("Account: " + n.accountID + "\r\n")
	b.WriteString("Time: " + n.timestamp.UTC().Format(time.RFC1123) + "\r\n")
	b.WriteString("\r\nYou get this email because a NetBird notification channel lists this address.\r\n")
	return b.String()
}

func bodyValue(v string) string {
	v = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 {
			return ' '
		}
		return r
	}, v)
	if len(v) > maxDetailValueLen {
		v = strings.ToValidUTF8(v[:maxDetailValueLen], "") + "..."
	}
	return v
}
