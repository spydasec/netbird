package recording

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/timestamppb"

	recorderproto "github.com/netbirdio/netbird/shared/sshrecording/proto"
	"github.com/netbirdio/netbird/util/embeddedroots"
)

// dialTimeout bounds the recorder dial so an unreachable recorder fails fast.
// Generous because the dial itself wakes NetBird's lazy peer connection and
// must cover a cold start; pre-waiting for readiness never triggers it.
const dialTimeout = 20 * time.Second

// closeDrainTimeout bounds the SessionEnd ack wait in Close.
const closeDrainTimeout = 5 * time.Second

// heartbeatInterval keeps idle sessions alive so the recorder can drop abandoned
// streams (a DoS vector). Must stay well under recordergrpc.idleStreamTimeout.
const heartbeatInterval = 30 * time.Second

// recvStatusWait bounds Write's wait for recvLoop's terminal status after a
// Send failure. Short, since recvLoop usually has it already.
const recvStatusWait = 2 * time.Second

// Session streams one SSH session's PTY output (never input) to the recorder.
type Session struct {
	conn          *grpc.ClientConn
	stream        recorderproto.RecorderService_StreamClient
	cancel        context.CancelFunc
	mu            sync.Mutex
	closed        bool
	recvErr       error
	recvDone      chan struct{}
	heartbeatStop chan struct{}

	lostOnce sync.Once
	lost     chan struct{}
	lostErr  error
}

type SessionStartInfo struct {
	SessionID      string
	ClaimedPeerID  string
	JWTUserIDHash  string
	OSUsername     string
	Cols, Rows     uint32
	SourcePeerID   string
	SourcePeerName string
	SourcePeerIP   string
}

// Dial opens a recording stream to management's URL addr, authenticated by token, and
// starts the session.
func Dial(ctx context.Context, addr, token string, info SessionStartInfo) (*Session, error) {
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	target, opts, err := dialTarget(addr, token)
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		return nil, fmt.Errorf("dial recorder %s: %w", addr, err)
	}

	client := recorderproto.NewRecorderServiceClient(conn)
	streamCtx, streamCancel := context.WithCancel(ctx)
	stream, err := client.Stream(streamCtx)
	if err != nil {
		streamCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("open recording stream to %s: %w", addr, err)
	}

	start := &recorderproto.RecordEvent{
		Event: &recorderproto.RecordEvent_Start{
			Start: &recorderproto.SessionStart{
				SessionId:      info.SessionID,
				ClaimedPeerId:  info.ClaimedPeerID,
				JwtUserIdHash:  info.JWTUserIDHash,
				OsUsername:     info.OSUsername,
				Cols:           info.Cols,
				Rows:           info.Rows,
				StartedAt:      timestamppb.Now(),
				SourcePeerId:   info.SourcePeerID,
				SourcePeerName: info.SourcePeerName,
				SourcePeerIp:   info.SourcePeerIP,
			},
		},
	}
	if err := sendWithDeadline(dialCtx, stream, start); err != nil {
		streamCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("send SessionStart to %s: %w", addr, err)
	}
	// Management acks the start only once it has accepted the session, so a
	// rejected recording fails here instead of letting the session run unrecorded.
	if err := recvWithDeadline(dialCtx, stream); err != nil {
		streamCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("recording not accepted by %s: %w", addr, err)
	}

	sess := newSession(conn, stream, streamCancel)
	go sess.heartbeatLoop()
	return sess, nil
}

func newSession(conn *grpc.ClientConn, stream recorderproto.RecorderService_StreamClient, cancel context.CancelFunc) *Session {
	s := &Session{
		conn: conn, stream: stream, cancel: cancel,
		recvDone: make(chan struct{}), heartbeatStop: make(chan struct{}), lost: make(chan struct{}),
	}
	go s.recvLoop()
	return s
}

// heartbeatLoop sends periodic Heartbeats until Close; errors are left to Write/Close to surface.
func (s *Session) heartbeatLoop() {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.heartbeatStop:
			return
		case <-ticker.C:
			s.sendHeartbeat()
		}
	}
}

func (s *Session) sendHeartbeat() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if err := s.stream.Send(&recorderproto.RecordEvent{
		Event: &recorderproto.RecordEvent_Heartbeat{Heartbeat: &recorderproto.Heartbeat{}},
	}); err != nil {
		log.Debugf("recording: send heartbeat: %v", err)
		s.markLost(err)
	}
}

func (s *Session) recvLoop() {
	for {
		if _, err := s.stream.Recv(); err != nil {
			s.recvErr = err
			close(s.recvDone)
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if !closed {
				s.markLost(err)
			}
			return
		}
	}
}

func (s *Session) markLost(err error) {
	s.lostOnce.Do(func() {
		s.lostErr = err
		close(s.lost)
	})
}

func (s *Session) Lost() <-chan struct{} {
	return s.lost
}

func (s *Session) LostErr() error {
	<-s.lost
	return s.lostErr
}

func (s *Session) Closed() <-chan struct{} {
	return s.heartbeatStop
}

func recvWithDeadline(ctx context.Context, stream recorderproto.RecorderService_StreamClient) error {
	done := make(chan error, 1)
	go func() {
		_, err := stream.Recv()
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// sendWithDeadline sends SessionStart within Dial's timeout. Later sends are unbounded, since sessions may idle.
func sendWithDeadline(ctx context.Context, stream recorderproto.RecorderService_StreamClient, ev *recorderproto.RecordEvent) error {
	done := make(chan error, 1)
	go func() { done <- stream.Send(ev) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Write sends p as an Output event. PTY output only, never client input.
func (s *Session) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, io.ErrClosedPipe
	}

	err := s.stream.Send(&recorderproto.RecordEvent{
		Event: &recorderproto.RecordEvent_Output{
			Output: &recorderproto.Output{Data: p},
		},
	})
	if err != nil {
		select {
		case <-s.recvDone:
			err = s.recvErr
		case <-time.After(recvStatusWait):
		}
		return 0, fmt.Errorf("send recording output: %w", err)
	}
	return len(p), nil
}

// Resize sends a terminal resize event.
func (s *Session) Resize(cols, rows uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return io.ErrClosedPipe
	}

	err := s.stream.Send(&recorderproto.RecordEvent{
		Event: &recorderproto.RecordEvent_Resize{
			Resize: &recorderproto.Resize{Cols: cols, Rows: rows},
		},
	})
	if err != nil {
		return fmt.Errorf("send recording resize: %w", err)
	}
	return nil
}

// Close ends the recording stream. Idempotent; errors are only logged.
func (s *Session) Close(exitCode int32) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	close(s.heartbeatStop)

	if err := s.stream.Send(&recorderproto.RecordEvent{
		Event: &recorderproto.RecordEvent_End{
			End: &recorderproto.SessionEnd{ExitCode: exitCode},
		},
	}); err != nil {
		log.Debugf("recording: send SessionEnd: %v", err)
	}
	if err := s.stream.CloseSend(); err != nil {
		log.Debugf("recording: close send: %v", err)
	}

	select {
	case <-s.recvDone:
	case <-time.After(closeDrainTimeout):
		log.Debugf("recording: timed out waiting for recorder to ack SessionEnd")
	}

	s.cancel()
	if err := s.conn.Close(); err != nil {
		log.Debugf("recording: close connection: %v", err)
	}
}

func dialTarget(addr, token string) (string, []grpc.DialOption, error) {
	if token == "" {
		return "", nil, fmt.Errorf("no recording token for %q", addr)
	}
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return "", nil, fmt.Errorf("invalid recording address %q", addr)
	}
	secure := u.Scheme == "https"
	if !secure && (u.Scheme != "http" || !isLoopbackHost(u.Hostname())) {
		return "", nil, fmt.Errorf("recording address %q must be https", addr)
	}
	creds := insecure.NewCredentials()
	if secure {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = embeddedroots.Get()
		}
		creds = credentials.NewTLS(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
	}
	return u.Host, []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithPerRPCCredentials(bearerToken{value: token, secure: secure}),
	}, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

type bearerToken struct {
	value  string
	secure bool
}

func (b bearerToken) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": b.value}, nil
}

func (b bearerToken) RequireTransportSecurity() bool {
	return b.secure
}
