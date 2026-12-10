package server

import (
	"context"
	"time"

	"github.com/gliderlabs/ssh"
	log "github.com/sirupsen/logrus"
)

const (
	keepaliveInterval  = 15 * time.Second
	keepaliveMaxMissed = 3
	keepaliveRequest   = "keepalive@openssh.com"
)

type keepaliveStartedKey struct{}

type keepaliveConn interface {
	SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error)
	Close() error
}

func startKeepalive(sctx ssh.Context, logger *log.Entry) {
	conn, ok := sctx.Value(ssh.ContextKeyConn).(keepaliveConn)
	if !ok || sctx.Value(keepaliveStartedKey{}) != nil {
		return
	}
	sctx.SetValue(keepaliveStartedKey{}, true)
	go keepalive(sctx, conn, keepaliveInterval, keepaliveMaxMissed, logger)
}

func keepalive(ctx context.Context, conn keepaliveConn, interval time.Duration, maxMissed int, logger *log.Entry) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	missed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if probe(ctx, conn, interval) {
			missed = 0
			continue
		}
		missed++
		if missed < maxMissed {
			continue
		}
		logger.Infof("closing SSH connection: no reply to %d keepalives", missed)
		if err := conn.Close(); err != nil {
			logger.Debugf("close unresponsive SSH connection: %v", err)
		}
		return
	}
}

func probe(ctx context.Context, conn keepaliveConn, timeout time.Duration) bool {
	replied := make(chan bool, 1)
	go func() {
		_, _, err := conn.SendRequest(keepaliveRequest, true, nil)
		replied <- err == nil
	}()
	select {
	case ok := <-replied:
		return ok
	case <-time.After(timeout):
		return false
	case <-ctx.Done():
		return true
	}
}
