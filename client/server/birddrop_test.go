package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os/user"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/netbirdio/netbird/client/birddrop"
	"github.com/netbirdio/netbird/client/internal/ipcauth"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/proto"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type birddropSendTestStream struct {
	grpc.ServerStream
	ctx    context.Context
	events []*proto.BirddropSendEvent
}

type birddropReceiveTestStream struct {
	grpc.ServerStream
	ctx    context.Context
	events []*proto.BirddropReceiveEvent
}

func freeBirddropPort(t *testing.T) int {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	return port
}

func waitBirddropReady(t *testing.T, port int) {
	t.Helper()

	deadline := time.Now().Add(2 * time.Second)

	for time.Now().Before(deadline) {
		resp, err := http.Get(fmt.Sprintf(
			"http://127.0.0.1:%d/birddrop/ping",
			port,
		))
		if err == nil {
			_ = resp.Body.Close()

			if resp.StatusCode == http.StatusOK {
				return
			}
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("birddrop listener did not become ready")
}

func (s *birddropSendTestStream) Context() context.Context {
	return s.ctx
}

func (s *birddropSendTestStream) Send(ev *proto.BirddropSendEvent) error {
	s.events = append(s.events, ev)
	return nil
}

func (s *birddropReceiveTestStream) Context() context.Context {
	return s.ctx
}

func (s *birddropReceiveTestStream) Send(ev *proto.BirddropReceiveEvent) error {
	s.events = append(s.events, ev)
	return nil
}

func birddropCallerContext(t *testing.T) context.Context {
	t.Helper()

	id, err := ipcauth.CurrentProcessIdentity()
	require.NoError(t, err)

	return grpcpeer.NewContext(
		context.Background(),
		&grpcpeer.Peer{
			AuthInfo: ipcauth.AuthInfo{
				Identity: id,
			},
		},
	)
}

func TestBirddropListAndRejectRPC(t *testing.T) {
	port := freeBirddropPort(t)

	mgr, err := birddrop.NewManager("receiver.netbird.cloud", nil)
	require.NoError(t, err)

	go func() {
		_ = mgr.Serve([]string{"127.0.0.1"}, port)
	}()

	waitBirddropReady(t, port)

	t.Cleanup(func() {
		_ = mgr.Shutdown()
	})

	installBirdDropManager(t, mgr)

	offer := map[string]any{
		"id":   "0123456789abcdef0123456789abcdef",
		"name": "rpc-test.txt",
		"size": 5,
		"type": "file", "is_dir": false,
		"from":         "sender.netbird.cloud",
		"port":         birddrop.DefaultPort,
		"expires_unix": time.Now().Add(time.Minute).Unix(),
	}

	body, err := json.Marshal(offer)
	require.NoError(t, err)

	resp, err := http.Post(
		fmt.Sprintf("http://127.0.0.1:%d/birddrop/offer", port),
		"application/json",
		bytes.NewReader(body),
	)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	s := &Server{}

	list, err := s.BirddropList(
		context.Background(),
		&proto.BirddropListRequest{},
	)
	require.NoError(t, err)
	require.Len(t, list.Items, 1)

	require.Equal(
		t,
		"0123456789abcdef0123456789abcdef",
		list.Items[0].Id,
	)
	require.Equal(t, "rpc-test.txt", list.Items[0].Name)
	require.Equal(t, int64(5), list.Items[0].Size)
	require.False(t, list.Items[0].IsDir)

	rejected, err := s.BirddropReject(
		context.Background(),
		&proto.BirddropRejectRequest{
			Ids: []string{
				"0123456789abcdef0123456789abcdef",
			},
		},
	)
	require.NoError(t, err)
	require.Equal(t, int32(1), rejected.Rejected)

	list, err = s.BirddropList(
		context.Background(),
		&proto.BirddropListRequest{},
	)
	require.NoError(t, err)
	require.Empty(t, list.Items)
}

func TestBirddropReceiveClipboardDoesNotRequireDestination(t *testing.T) {
	senderPort := freeBirddropPort(t)
	receiverPort := freeBirddropPort(t)

	sender, err := birddrop.NewManager("sender.netbird.cloud", nil)
	require.NoError(t, err)

	receiver, err := birddrop.NewManager("receiver.netbird.cloud", nil)
	require.NoError(t, err)

	go func() {
		_ = sender.Serve([]string{"127.0.0.1"}, senderPort)
	}()

	go func() {
		_ = receiver.Serve([]string{"127.0.0.1"}, receiverPort)
	}()

	waitBirddropReady(t, senderPort)
	waitBirddropReady(t, receiverPort)

	t.Cleanup(func() {
		_ = sender.Shutdown()
		_ = receiver.Shutdown()
	})

	installBirdDropManager(t, receiver)

	const text = "clipboard from server test"

	events, err := sender.SendClipboard(
		context.Background(),
		"127.0.0.1",
		receiverPort,
		"receiver.netbird.cloud",
		text,
		time.Minute,
	)
	require.NoError(t, err)

	select {
	case ev := <-events:
		require.Equal(t, birddrop.StateWaiting, ev.State)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for clipboard offer")
	}

	items := receiver.List()
	require.Len(t, items, 1)
	require.Equal(t, birddrop.PayloadClipboard, items[0].Type)

	stream := &birddropReceiveTestStream{
		ctx: birddropCallerContext(t),
	}

	err = (&Server{}).BirddropReceive(
		&proto.BirddropReceiveRequest{
			Ids: []string{items[0].ID},
		},
		stream,
	)
	require.NoError(t, err)

	require.NotEmpty(t, stream.events)

	final := stream.events[len(stream.events)-1]
	require.Equal(t, "done", final.GetState())
	require.Equal(
		t,
		proto.BirddropPayloadType_BIRDDROP_PAYLOAD_TYPE_CLIPBOARD,
		final.GetType(),
	)
	require.Equal(t, text, final.GetClipboardText())
	require.Empty(t, final.GetSavedAs())
	require.Empty(t, final.GetName())

	var senderFinal birddrop.SendEvent
	for ev := range events {
		senderFinal = ev
	}

	require.Equal(t, birddrop.StateDelivered, senderFinal.State)
	require.Equal(t, birddrop.PayloadClipboard, senderFinal.Type)
}

func TestBirddropSendRoutesClipboardWithoutFilesystemAccess(t *testing.T) {
	resetBirdDropState(t)

	s := &Server{
		rootCtx:        context.Background(),
		statusRecorder: peer.NewRecorder(""),
	}

	s.statusRecorder.UpdateLocalPeerState(peer.LocalPeerState{
		IP:   "127.0.0.1",
		FQDN: "sender.netbird.cloud",
	})

	stream := &birddropSendTestStream{
		ctx: birddropCallerContext(t),
	}

	err := s.BirddropSend(
		&proto.BirddropSendRequest{
			Peer: "127.0.0.1",

			// If the clipboard branch accidentally falls through to the
			// filesystem path, this path must fail.
			Path: "/this/path/must/not/be/opened",

			Type: proto.BirddropPayloadType_BIRDDROP_PAYLOAD_TYPE_CLIPBOARD,

			// Empty clipboard is rejected by SendClipboard before any network
			// offer is made.
			ClipboardText:  "",
			TimeoutSeconds: 30,
		},
		stream,
	)

	require.ErrorContains(t, err, "clipboard is empty")
}

func resetBirdDropState(t *testing.T) {
	t.Helper()
	clearBirdDropState()
	t.Cleanup(clearBirdDropState)
}

func clearBirdDropState() {
	birdDrop.startMu.Lock()
	defer birdDrop.startMu.Unlock()

	birdDrop.mu.Lock()
	mgr := birdDrop.mgr
	timer := birdDrop.idleTimer

	birdDrop.mgr = nil
	birdDrop.gen++
	birdDrop.enabled = false
	birdDrop.activeSends = 0
	birdDrop.idleTimer = nil
	birdDrop.watchDecision = sync.Once{}
	birdDrop.mu.Unlock()

	if timer != nil {
		timer.Stop()
	}
	if mgr != nil {
		_ = mgr.Shutdown()
	}
}

func installBirdDropManager(t *testing.T, mgr *birddrop.Manager) {
	t.Helper()
	resetBirdDropState(t)
	birdDrop.mu.Lock()
	birdDrop.mgr = mgr
	birdDrop.enabled = true
	birdDrop.signalLocked()
	birdDrop.mu.Unlock()
}

func TestBirdDropDisabledDoesNotStartTransport(t *testing.T) {
	resetBirdDropState(t)

	s := &Server{}

	s.startBirdDrop()

	birdDrop.mu.Lock()
	defer birdDrop.mu.Unlock()

	require.False(t, birdDrop.enabled)
	require.Nil(t, birdDrop.mgr)
	require.Equal(t, 0, birdDrop.activeSends)
}

func TestBirdDropReleaseSchedulesShutdownWhenInboundDisabled(t *testing.T) {
	resetBirdDropState(t)

	mgr, err := birddrop.NewManager("", nil)
	require.NoError(t, err)

	birdDrop.mu.Lock()
	birdDrop.mgr = mgr
	birdDrop.enabled = false
	birdDrop.activeSends = 1
	birdDrop.mu.Unlock()

	s := &Server{}
	s.releaseBirdDropTransport()

	birdDrop.mu.Lock()
	defer birdDrop.mu.Unlock()

	require.Equal(t, 0, birdDrop.activeSends)
	require.NotNil(t, birdDrop.idleTimer)
}

func TestBirdDropReleaseKeepsTransportWhenInboundEnabled(t *testing.T) {
	resetBirdDropState(t)

	mgr, err := birddrop.NewManager("", nil)
	require.NoError(t, err)

	birdDrop.mu.Lock()
	birdDrop.mgr = mgr
	birdDrop.enabled = true
	birdDrop.activeSends = 1
	birdDrop.mu.Unlock()

	s := &Server{}
	s.releaseBirdDropTransport()

	birdDrop.mu.Lock()
	defer birdDrop.mu.Unlock()

	require.Equal(t, 0, birdDrop.activeSends)
	require.Same(t, mgr, birdDrop.mgr)
	require.Nil(t, birdDrop.idleTimer)
}

func TestBirdDropOnDemandTransportStartsAndStops(t *testing.T) {
	resetBirdDropState(t)

	s := &Server{
		rootCtx:        context.Background(),
		statusRecorder: peer.NewRecorder(""),
	}

	s.statusRecorder.UpdateLocalPeerState(peer.LocalPeerState{
		IP: "127.0.0.1",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mgr, err := s.acquireBirdDropTransport(ctx)
	require.NoError(t, err)
	require.NotNil(t, mgr)
	require.NotEmpty(t, mgr.BoundAddrs())

	birdDrop.mu.Lock()
	require.False(t, birdDrop.enabled)
	require.Equal(t, 1, birdDrop.activeSends)
	require.Same(t, mgr, birdDrop.mgr)
	birdDrop.mu.Unlock()

	s.releaseBirdDropTransport()

	require.Eventually(t, func() bool {
		birdDrop.mu.Lock()
		defer birdDrop.mu.Unlock()

		return birdDrop.mgr == nil &&
			birdDrop.activeSends == 0
	}, birdDropIdleTimeout+2*time.Second, 25*time.Millisecond)
}

type birddropWatchTestStream struct {
	grpc.ServerStream
	ctx    context.Context
	events chan *proto.BirddropWatchEvent
}

func (s *birddropWatchTestStream) Context() context.Context {
	return s.ctx
}

func (s *birddropWatchTestStream) Send(ev *proto.BirddropWatchEvent) error {
	s.events <- ev
	return nil
}

func nextWatchEvent(t *testing.T, events <-chan *proto.BirddropWatchEvent) *proto.BirddropWatchEvent {
	t.Helper()
	select {
	case ev := <-events:
		return ev
	case <-time.After(3 * time.Second):
		t.Fatal("no watch event arrived")
		return nil
	}
}

func postTestOffer(t *testing.T, port int, id, name string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"id":           id,
		"name":         name,
		"size":         5,
		"type":         "file",
		"is_dir":       false,
		"from":         "sender.netbird.cloud",
		"port":         birddrop.DefaultPort,
		"expires_unix": time.Now().Add(time.Minute).Unix(),
	})
	require.NoError(t, err)

	resp, err := http.Post(
		fmt.Sprintf("http://127.0.0.1:%d/birddrop/offer", port),
		"application/json",
		bytes.NewReader(body),
	)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
}

func TestBirddropWatchStreamsOfferChanges(t *testing.T) {
	resetBirdDropState(t)
	s := &Server{statusRecorder: peer.NewRecorder("")}

	ctx, cancel := context.WithCancel(birddropCallerContext(t))
	stream := &birddropWatchTestStream{ctx: ctx, events: make(chan *proto.BirddropWatchEvent, 8)}
	done := make(chan error, 1)
	go func() { done <- s.BirddropWatch(&proto.BirddropWatchRequest{}, stream) }()

	// With no transport running the first event is an empty, disabled list.
	ev := nextWatchEvent(t, stream.events)
	assert.Empty(t, ev.Items, "no offers before the transport starts")
	assert.False(t, ev.ReceivingEnabled, "receiving starts off")
	assert.False(t, ev.BlockedByAdmin, "management has not blocked Bird Drop")

	port := freeBirddropPort(t)
	mgr, err := birddrop.NewManager("receiver.netbird.cloud", nil)
	require.NoError(t, err)
	go func() { _ = mgr.Serve([]string{"127.0.0.1"}, port) }()
	waitBirddropReady(t, port)
	t.Cleanup(func() { _ = mgr.Shutdown() })
	installBirdDropManager(t, mgr)

	ev = nextWatchEvent(t, stream.events)
	assert.True(t, ev.ReceivingEnabled, "installing the manager turns receiving on")

	const id = "0123456789abcdef0123456789abcdef"
	postTestOffer(t, port, id, "watch.txt")
	ev = nextWatchEvent(t, stream.events)
	require.Len(t, ev.Items, 1, "the new offer should be streamed")
	assert.Equal(t, id, ev.Items[0].Id)
	assert.Equal(t, "watch.txt", ev.Items[0].Name)

	_, err = s.BirddropReject(context.Background(), &proto.BirddropRejectRequest{Ids: []string{id}})
	require.NoError(t, err)
	ev = nextWatchEvent(t, stream.events)
	assert.Empty(t, ev.Items, "the rejected offer should be gone")

	// The administrator turning Bird Drop off is reported on the same stream.
	s.statusRecorder.SetBirdDropAllowed(false)
	s.applyBirdDropDecision()
	ev = nextWatchEvent(t, stream.events)
	assert.True(t, ev.BlockedByAdmin, "management block should be reported")
	assert.False(t, ev.ReceivingEnabled, "receiving is off once blocked")

	cancel()
	select {
	case err := <-done:
		assert.NoError(t, err, "closing the stream ends the watch cleanly")
	case <-time.After(3 * time.Second):
		t.Fatal("watch did not return after the stream closed")
	}
}

func TestBirddropWatchRequiresLocalCaller(t *testing.T) {
	resetBirdDropState(t)
	s := &Server{statusRecorder: peer.NewRecorder("")}
	stream := &birddropWatchTestStream{
		ctx:    context.Background(),
		events: make(chan *proto.BirddropWatchEvent, 1),
	}

	err := s.BirddropWatch(&proto.BirddropWatchRequest{}, stream)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "a caller without a local identity is refused")
	assert.Empty(t, stream.events, "nothing is sent to a refused caller")
}

func TestSetConfigAppliesBirdDropToRunningDaemon(t *testing.T) {
	resetBirdDropState(t)
	tempDir := t.TempDir()
	origDir, origPath, origState := profilemanager.DefaultConfigPathDir, profilemanager.DefaultConfigPath, profilemanager.ActiveProfileStatePath
	profilemanager.ConfigDirOverride = tempDir
	profilemanager.DefaultConfigPathDir = tempDir
	profilemanager.ActiveProfileStatePath = filepath.Join(tempDir, "active_profile.json")
	profilemanager.DefaultConfigPath = filepath.Join(tempDir, "default.json")
	t.Cleanup(func() {
		profilemanager.DefaultConfigPathDir, profilemanager.DefaultConfigPath, profilemanager.ActiveProfileStatePath = origDir, origPath, origState
		profilemanager.ConfigDirOverride = ""
	})

	currUser, err := user.Current()
	require.NoError(t, err)
	profPath := filepath.Join(tempDir, "test-profile.json")
	cfg, err := profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{
		ConfigPath:    profPath,
		ManagementURL: "https://api.netbird.io:443",
	})
	require.NoError(t, err)
	pm := profilemanager.ServiceManager{}
	require.NoError(t, pm.SetActiveProfileState(&profilemanager.ActiveProfileState{
		ID:       "test-profile",
		Username: currUser.Username,
	}))

	ctx := rootCtx()
	s := New(ctx, "console", "", false, false, false, false)
	// A daemon that is up holds the profile's config, as after login.
	s.config = cfg
	require.False(t, birdDropEnabled(), "Bird Drop starts off")

	set := func(on bool) {
		t.Helper()
		_, err := s.SetConfig(withTarget(ctx, profPath), &proto.SetConfigRequest{
			ProfileName:   "test-profile",
			Username:      currUser.Username,
			AllowBirdDrop: &on,
		})
		require.NoError(t, err)
	}

	set(true)
	assert.True(t, birdDropEnabled(), "turning Bird Drop on takes effect without a new login")

	set(false)
	assert.False(t, birdDropEnabled(), "turning Bird Drop off takes effect without a new login")
}
