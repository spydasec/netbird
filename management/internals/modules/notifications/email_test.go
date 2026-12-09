package notifications

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/activity"
)

type fakeSMTP struct {
	addr          string
	cert          tls.Certificate
	pool          *x509.CertPool
	offerSTARTTLS bool
	rcptCode      int
	refuse        map[string]bool // recipients answered 550
	dropOnQuit    bool

	mu       sync.Mutex
	auths    []bool // whether each AUTH arrived over TLS
	from     string
	rcpts    []string
	messages []string
}

func newFakeSMTP(t *testing.T, offerSTARTTLS bool) *fakeSMTP {
	t.Helper()
	cert, pool := testCert(t)
	f := &fakeSMTP{cert: cert, pool: pool, offerSTARTTLS: offerSTARTTLS, rcptCode: 250}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	f.addr = lis.Addr().String()
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeSMTP) port(t *testing.T) int {
	ap, err := netip.ParseAddrPort(f.addr)
	require.NoError(t, err)
	return int(ap.Port())
}

func (f *fakeSMTP) serve(conn net.Conn) {
	defer conn.Close()
	tp := textproto.NewConn(conn)
	secure := false
	_ = tp.PrintfLine("220 fake ESMTP")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		verb := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		switch verb {
		case "EHLO", "HELO":
			if f.offerSTARTTLS && !secure {
				_ = tp.PrintfLine("250-fake\r\n250-STARTTLS\r\n250 AUTH PLAIN")
			} else {
				_ = tp.PrintfLine("250-fake\r\n250 AUTH PLAIN")
			}
		case "STARTTLS":
			_ = tp.PrintfLine("220 go ahead")
			tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			if tc.Handshake() != nil {
				return
			}
			conn, secure = tc, true
			tp = textproto.NewConn(conn)
		case "AUTH":
			f.mu.Lock()
			f.auths = append(f.auths, secure)
			f.mu.Unlock()
			_ = tp.PrintfLine("235 ok")
		case "MAIL":
			f.mu.Lock()
			f.from = line
			f.mu.Unlock()
			_ = tp.PrintfLine("250 ok")
		case "RCPT":
			f.mu.Lock()
			f.rcpts = append(f.rcpts, line)
			code := f.rcptCode
			for addr := range f.refuse {
				if strings.Contains(line, "<"+addr+">") {
					code = 550
				}
			}
			f.mu.Unlock()
			_ = tp.PrintfLine("%d rcpt", code)
		case "DATA":
			_ = tp.PrintfLine("354 send")
			body, err := tp.ReadDotLines()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.messages = append(f.messages, strings.Join(body, "\n"))
			f.mu.Unlock()
			_ = tp.PrintfLine("250 queued")
		case "QUIT":
			if !f.dropOnQuit {
				_ = tp.PrintfLine("221 bye")
			}
			return
		default:
			_ = tp.PrintfLine("500 unknown")
		}
	}
}

func (f *fakeSMTP) snapshot() (auths []bool, rcpts, messages []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]bool(nil), f.auths...), append([]string(nil), f.rcpts...), append([]string(nil), f.messages...)
}

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fake smtp"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func testMailer(t *testing.T, f *fakeSMTP, security string) *mailer {
	t.Helper()
	cfg := nbconfig.SMTPConfig{Host: "127.0.0.1", Port: f.port(t), From: "NetBird <nb@example.com>", Security: security}
	if security != securityNone {
		cfg.Username, cfg.Password = "nb", "smtp-pass"
	}
	m, err := newMailer(cfg)
	require.NoError(t, err)
	m.rootCAs = f.pool
	return m
}

func testNotification() *notification {
	return &notification{
		eventType: EventPeerAdd,
		accountID: testAccountID,
		timestamp: time.Now(),
		meta:      map[string]any{"name": "laptop\r\nBcc: attacker@evil.example", "ip": "100.64.0.9"},
	}
}

func TestMailer_SendsOverSTARTTLS(t *testing.T) {
	f := newFakeSMTP(t, true)
	m := testMailer(t, f, securitySTARTTLS)

	require.NoError(t, m.send(context.Background(), []string{"alice@rcpt.test", "bob@rcpt.test"}, testNotification()))

	auths, rcpts, messages := f.snapshot()
	assert.Equal(t, []bool{true}, auths, "credentials are sent once, and only after STARTTLS")
	assert.Equal(t, []string{"RCPT TO:<alice@rcpt.test>", "RCPT TO:<bob@rcpt.test>"}, rcpts)
	require.Len(t, messages, 1)
	msg := messages[0]
	headers, body, _ := strings.Cut(msg, "\n\n")
	assert.Contains(t, headers, "Subject: [NetBird] Peer added")
	assert.Contains(t, headers, "To: undisclosed-recipients:;", "recipients do not see each other")
	assert.NotContains(t, headers, "rcpt.test")
	assert.NotContains(t, headers, "attacker@evil.example", "a peer name cannot add a header")
	assert.Contains(t, body, "laptop  Bcc: attacker@evil.example", "account values stay on one body line")
}

func TestMailer_RequiresSTARTTLS(t *testing.T) {
	f := newFakeSMTP(t, false)
	m := testMailer(t, f, securitySTARTTLS)

	err := m.send(context.Background(), []string{"a@example.com"}, testNotification())
	require.Error(t, err)
	var permanent permanentError
	assert.True(t, errors.As(err, &permanent), "a server without STARTTLS is not retried")
	auths, _, messages := f.snapshot()
	assert.Empty(t, auths, "the credentials never crossed an unencrypted session")
	assert.Empty(t, messages)
}

func TestMailer_ClassifiesReplies(t *testing.T) {
	for code, wantPermanent := range map[int]bool{450: false, 550: true} {
		f := newFakeSMTP(t, true)
		f.rcptCode = code
		err := testMailer(t, f, securitySTARTTLS).send(context.Background(), []string{"a@example.com"}, testNotification())
		require.Error(t, err)
		var permanent permanentError
		assert.Equal(t, wantPermanent, errors.As(err, &permanent), "reply %d", code)
	}
}

func TestNewMailer(t *testing.T) {
	m, err := newMailer(nbconfig.SMTPConfig{})
	assert.NoError(t, err)
	assert.Nil(t, m, "no host means no email")

	for name, cfg := range map[string]nbconfig.SMTPConfig{
		"credentials without TLS": {Host: "mail", From: "nb@example.com", Security: "none", Username: "u", Password: "p"},
		"unknown security":        {Host: "mail", From: "nb@example.com", Security: "ssl3"},
		"bad from":                {Host: "mail", From: "not an address"},
	} {
		_, err := newMailer(cfg)
		assert.Error(t, err, name)
	}

	m, err = newMailer(nbconfig.SMTPConfig{Host: "mail", From: "nb@example.com", Security: "tls"})
	require.NoError(t, err)
	assert.Equal(t, "mail:465", m.addr, "implicit TLS defaults to port 465")
}

func TestDelivery_Email(t *testing.T) {
	f := newFixture(t, true)
	smtpSrv := newFakeSMTP(t, false)

	rec := f.call(t, testAdminID, http.MethodPost, "/channels", map[string]any{
		"type": "email", "enabled": true, "event_types": []string{"user.join"},
		"target": map[string]any{"emails": []string{"ops@example.com"}},
	})
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, "email cannot be enabled without an SMTP server: %s", rec.Body.String())

	f.module.mailer = testMailer(t, smtpSrv, securityNone)
	f.createChannel(t, map[string]any{
		"type": "email", "enabled": true, "event_types": []string{"user.join"},
		"target": map[string]any{"emails": []string{"ops@example.com"}},
	})
	f.save(t, &activity.Event{Activity: activity.UserJoined, TargetID: testAdminID})

	require.Eventually(t, func() bool {
		_, _, messages := smtpSrv.snapshot()
		return len(messages) == 1
	}, 5*time.Second, 10*time.Millisecond)
	_, rcpts, messages := smtpSrv.snapshot()
	assert.Equal(t, []string{"RCPT TO:<ops@example.com>"}, rcpts)
	assert.Contains(t, messages[0], "Subject: [NetBird] User joined")
	assert.Contains(t, messages[0], "User: ", "the joined user is named")
}

func TestMailer_RefusedRecipientDoesNotBlockOthers(t *testing.T) {
	f := newFakeSMTP(t, true)
	f.refuse = map[string]bool{"gone@rcpt.test": true}
	err := testMailer(t, f, securitySTARTTLS).send(context.Background(), []string{"gone@rcpt.test", "ops@rcpt.test"}, testNotification())
	require.NoError(t, err, "the message goes to the recipients the server accepts")
	_, _, messages := f.snapshot()
	assert.Len(t, messages, 1)

	f.refuse["ops@rcpt.test"] = true
	err = testMailer(t, f, securitySTARTTLS).send(context.Background(), []string{"gone@rcpt.test", "ops@rcpt.test"}, testNotification())
	var permanent permanentError
	assert.True(t, errors.As(err, &permanent), "with every recipient refused it fails for good: %v", err)
}

func TestMailer_AcceptedMessageIsNotResent(t *testing.T) {
	f := newFakeSMTP(t, true)
	f.dropOnQuit = true
	require.NoError(t, testMailer(t, f, securitySTARTTLS).send(context.Background(), []string{"ops@rcpt.test"}, testNotification()))
}

func TestNew_InvalidSMTPDisablesEmailOnly(t *testing.T) {
	f := newFixture(t, false)
	m, err := New(Config{StoreEncryptionKey: mustKey(t), SMTP: nbconfig.SMTPConfig{Host: "mail", From: "not an address"}},
		f.st, f.events, nil)
	require.NoError(t, err, "a bad mail setting must not stop the server")
	assert.Nil(t, m.mailer)
}
