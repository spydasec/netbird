package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cryptossh "golang.org/x/crypto/ssh"
)

type fakeKeepaliveConn struct {
	reply   func() (bool, error) // nil means the client vanished: the request never returns
	sent    atomic.Int32
	closed  atomic.Bool
	blocked chan struct{}
}

func newFakeConn(reply func() (bool, error)) *fakeKeepaliveConn {
	return &fakeKeepaliveConn{reply: reply, blocked: make(chan struct{})}
}

func (c *fakeKeepaliveConn) SendRequest(string, bool, []byte) (bool, []byte, error) {
	c.sent.Add(1)
	if c.reply == nil {
		<-c.blocked
		return false, nil, errors.New("connection closed")
	}
	ok, err := c.reply()
	return ok, nil, err
}

func (c *fakeKeepaliveConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		close(c.blocked)
	}
	return nil
}

func runKeepalive(t *testing.T, conn *fakeKeepaliveConn, wait time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	done := make(chan struct{})
	go func() {
		keepalive(ctx, conn, 20*time.Millisecond, 3, log.NewEntry(log.StandardLogger()))
		close(done)
	}()
	<-done
}

func TestKeepalive(t *testing.T) {
	t.Run("a vanished client is disconnected after the missed probes", func(t *testing.T) {
		conn := newFakeConn(nil)
		runKeepalive(t, conn, 2*time.Second)
		assert.True(t, conn.closed.Load(), "a client that never replies is closed")
	})

	t.Run("a client that refuses the request counts as alive", func(t *testing.T) {
		// OpenSSH answers keepalive@openssh.com with a failure reply, which proves it is there.
		conn := newFakeConn(func() (bool, error) { return false, nil })
		runKeepalive(t, conn, 200*time.Millisecond)
		assert.False(t, conn.closed.Load(), "a refusal is a reply")
		assert.GreaterOrEqual(t, conn.sent.Load(), int32(3), "probes keep going while the client answers")
	})

	t.Run("a dead connection's send error counts as a miss", func(t *testing.T) {
		conn := newFakeConn(func() (bool, error) { return false, errors.New("EOF") })
		runKeepalive(t, conn, 2*time.Second)
		assert.True(t, conn.closed.Load(), "send errors are misses")
	})

	t.Run("it stops with the connection", func(t *testing.T) {
		conn := newFakeConn(func() (bool, error) { return true, nil })
		runKeepalive(t, conn, 50*time.Millisecond)
		sent := conn.sent.Load()
		time.Sleep(100 * time.Millisecond)
		assert.Equal(t, sent, conn.sent.Load(), "no probes after the connection's context ends")
		assert.False(t, conn.closed.Load())
	})
}

func TestKeepalive_RealClientReplies(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := cryptossh.NewSignerFromKey(key)
	require.NoError(t, err)
	srvCfg := &cryptossh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	b, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	a, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	clientDone := make(chan *cryptossh.Client, 1)
	go func() {
		c, chans, reqs, err := cryptossh.NewClientConn(b, "pipe", &cryptossh.ClientConfig{
			HostKeyCallback: cryptossh.InsecureIgnoreHostKey(), // test-only in-memory pair
		})
		if err != nil {
			clientDone <- nil
			return
		}
		clientDone <- cryptossh.NewClient(c, chans, reqs)
	}()
	srvConn, chans, reqs, err := cryptossh.NewServerConn(a, srvCfg)
	require.NoError(t, err)
	go cryptossh.DiscardRequests(reqs)
	go func() {
		for ch := range chans {
			_ = ch.Reject(cryptossh.Prohibited, "test")
		}
	}()
	client := <-clientDone
	require.NotNil(t, client)
	t.Cleanup(func() { _ = client.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	assert.True(t, probe(ctx, srvConn, time.Second), "a real client replies to keepalive@openssh.com")

	_ = client.Close()
	assert.False(t, probe(context.Background(), srvConn, 200*time.Millisecond), "a closed client does not")
}
