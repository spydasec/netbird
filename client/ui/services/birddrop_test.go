//go:build !android && !ios && !freebsd && !js

package services

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/netbirdio/netbird/client/proto"
)

type birdDropDaemon struct {
	proto.UnimplementedDaemonServiceServer

	watch        chan *proto.BirddropWatchEvent
	sendReqs     chan *proto.BirddropSendRequest
	sendEvents   []*proto.BirddropSendEvent
	holdSend     bool
	sendCanceled chan struct{}
	recvEvents   []*proto.BirddropReceiveEvent
	recvReqs     chan *proto.BirddropReceiveRequest
}

func (d *birdDropDaemon) BirddropWatch(_ *proto.BirddropWatchRequest, s grpc.ServerStreamingServer[proto.BirddropWatchEvent]) error {
	for {
		select {
		case <-s.Context().Done():
			return nil
		case ev := <-d.watch:
			if err := s.Send(ev); err != nil {
				return err
			}
		}
	}
}

func (d *birdDropDaemon) BirddropSend(req *proto.BirddropSendRequest, s grpc.ServerStreamingServer[proto.BirddropSendEvent]) error {
	d.sendReqs <- req
	for _, ev := range d.sendEvents {
		if err := s.Send(ev); err != nil {
			return err
		}
	}
	if d.holdSend {
		<-s.Context().Done()
		close(d.sendCanceled)
	}
	return nil
}

func (d *birdDropDaemon) BirddropReceive(req *proto.BirddropReceiveRequest, s grpc.ServerStreamingServer[proto.BirddropReceiveEvent]) error {
	d.recvReqs <- req
	for _, ev := range d.recvEvents {
		if err := s.Send(ev); err != nil {
			return err
		}
	}
	return nil
}

type staticConn struct{ cli proto.DaemonServiceClient }

func (c staticConn) Client() (proto.DaemonServiceClient, error) { return c.cli, nil }

func startBirdDropDaemon(t *testing.T, d proto.DaemonServiceServer) DaemonConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	proto.RegisterDaemonServiceServer(srv, d)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	cc, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cc.Close() })
	return staticConn{cli: proto.NewDaemonServiceClient(cc)}
}

func newBirdDropDaemon() *birdDropDaemon {
	return &birdDropDaemon{
		watch:        make(chan *proto.BirddropWatchEvent, 4),
		sendReqs:     make(chan *proto.BirddropSendRequest, 4),
		sendCanceled: make(chan struct{}),
		recvReqs:     make(chan *proto.BirddropReceiveRequest, 4),
	}
}

type recordedEvent struct {
	name string
	data any
}

type eventRecorder struct {
	events chan recordedEvent
}

func newEventRecorder() *eventRecorder {
	return &eventRecorder{events: make(chan recordedEvent, 64)}
}

func (r *eventRecorder) Emit(name string, data ...any) bool {
	var d any
	if len(data) > 0 {
		d = data[0]
	}
	r.events <- recordedEvent{name: name, data: d}
	return true
}

func (r *eventRecorder) nextTransfer(t *testing.T) BirdDropTransfer {
	t.Helper()
	for {
		select {
		case ev := <-r.events:
			if tr, ok := ev.data.(BirdDropTransfer); ok {
				return tr
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no transfer event arrived")
		}
	}
}

func (r *eventRecorder) nextOffers(t *testing.T) BirdDropState {
	t.Helper()
	for {
		select {
		case ev := <-r.events:
			if st, ok := ev.data.(BirdDropState); ok {
				return st
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no offers event arrived")
		}
	}
}

type fakeBirdDropDesktop struct {
	mu        sync.Mutex
	clipboard string
	copied    []string
}

func (f *fakeBirdDropDesktop) ChoosePath(context.Context, string, bool) (string, error) {
	return "", nil
}

func (f *fakeBirdDropDesktop) ClipboardText() (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clipboard, f.clipboard != ""
}

func (f *fakeBirdDropDesktop) SetClipboardText(text string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.copied = append(f.copied, text)
	return true
}

func newTestBirdDrop(t *testing.T, d *birdDropDaemon) (*BirdDrop, *eventRecorder, *fakeBirdDropDesktop) {
	t.Helper()
	rec := newEventRecorder()
	desk := &fakeBirdDropDesktop{}
	b := NewBirdDrop(startBirdDropDaemon(t, d), rec, desk, nil)
	t.Cleanup(func() { _ = b.ServiceShutdown() })
	return b, rec, desk
}

func TestBirdDropWatchAnnouncesOnlyNewOffers(t *testing.T) {
	d := newBirdDropDaemon()
	b, rec, _ := newTestBirdDrop(t, d)

	var mu sync.Mutex
	var announced []string
	b.onNew = func(o BirdDropOffer) {
		mu.Lock()
		announced = append(announced, o.ID)
		mu.Unlock()
	}
	b.Watch(context.Background())

	// An offer that was already waiting when the app started is shown, not announced.
	d.watch <- &proto.BirddropWatchEvent{
		ReceivingEnabled: true,
		Items:            []*proto.BirddropOffer{{Id: "old", Name: "a.txt", From: "laptop", Size: 3}},
	}
	st := rec.nextOffers(t)
	assert.True(t, st.Connected, "the first snapshot marks the stream connected")
	require.Len(t, st.Offers, 1, "the pending offer is listed")

	d.watch <- &proto.BirddropWatchEvent{
		ReceivingEnabled: true,
		Items: []*proto.BirddropOffer{
			{Id: "new", Name: "photos", From: "phone", IsDir: true, Type: proto.BirddropPayloadType_BIRDDROP_PAYLOAD_TYPE_DIRECTORY},
			{Id: "old", Name: "a.txt", From: "laptop", Size: 3},
		},
	}
	st = rec.nextOffers(t)
	require.Len(t, st.Offers, 2, "both offers are listed")
	assert.Equal(t, BirdDropKindFolder, st.Offers[0].Kind, "a directory offer is a folder")

	mu.Lock()
	assert.Equal(t, []string{"new"}, announced, "only the offer that arrived while running is announced")
	mu.Unlock()
	assert.Len(t, b.State(context.Background()).Offers, 2, "State returns the latest snapshot")
}

func TestBirdDropSendReportsProgressToDelivered(t *testing.T) {
	d := newBirdDropDaemon()
	d.sendEvents = []*proto.BirddropSendEvent{
		{State: "waiting", Name: "report.pdf", Total: 10},
		{State: "transferring", Name: "report.pdf", Transferred: 4, Total: 10},
		{State: "delivered", Name: "report.pdf", Transferred: 10, Total: 10},
	}
	b, rec, _ := newTestBirdDrop(t, d)

	path := filepath.Join(t.TempDir(), "report.pdf")
	require.NoError(t, os.WriteFile(path, []byte("0123456789"), 0o600))

	id, err := b.Send(context.Background(), "latifa-mbp", path)
	require.NoError(t, err)

	req := <-d.sendReqs
	assert.Equal(t, "latifa-mbp", req.GetPeer(), "the peer is passed through")
	assert.Equal(t, path, req.GetPath(), "the absolute path is passed through")
	assert.Equal(t, int64(birdDropSendTimeout.Seconds()), req.GetTimeoutSeconds(), "the CLI's accept timeout is used")

	var states []BirdDropTransferState
	for {
		tr := rec.nextTransfer(t)
		assert.Equal(t, id, tr.ID, "every event carries the transfer id")
		states = append(states, tr.State)
		if tr.State == BirdDropDone {
			assert.Equal(t, int64(10), tr.Transferred, "the final event reports every byte")
			break
		}
	}
	assert.Equal(t, []BirdDropTransferState{BirdDropWaiting, BirdDropWaiting, BirdDropRunning, BirdDropDone}, states,
		"the app's own waiting event comes first, then the daemon's states in order")
}

func TestBirdDropTransfersKeepsLatestStateUntilCleared(t *testing.T) {
	d := newBirdDropDaemon()
	d.sendEvents = []*proto.BirddropSendEvent{{State: "delivered", Name: "a.txt", Transferred: 2, Total: 2}}
	b, rec, _ := newTestBirdDrop(t, d)

	path := filepath.Join(t.TempDir(), "a.txt")
	require.NoError(t, os.WriteFile(path, []byte("hi"), 0o600))
	done, err := b.Send(context.Background(), "nb-phone", path)
	require.NoError(t, err)
	for rec.nextTransfer(t).State != BirdDropDone {
	}

	// A second send that stays pending must survive Clear.
	d.sendEvents = []*proto.BirddropSendEvent{{State: "waiting", Name: "b.txt"}}
	d.holdSend = true
	pending, err := b.Send(context.Background(), "nb-phone", path)
	require.NoError(t, err)
	rec.nextTransfer(t)
	rec.nextTransfer(t)

	list := b.Transfers(context.Background())
	require.Len(t, list, 2, "one entry per transfer, not per event")
	assert.Equal(t, pending, list[0].ID, "the newest transfer comes first")
	assert.Equal(t, done, list[1].ID)
	assert.Equal(t, BirdDropDone, list[1].State, "the entry holds the latest state")

	left := b.ClearFinished(context.Background())
	require.Len(t, left, 1, "only the finished send is cleared")
	assert.Equal(t, pending, left[0].ID)
	assert.Equal(t, left, b.Transfers(context.Background()), "Clear is kept")
}

func TestBirdDropCancelWithdrawsPendingSend(t *testing.T) {
	d := newBirdDropDaemon()
	d.sendEvents = []*proto.BirddropSendEvent{{State: "waiting", Name: "notes.txt"}}
	d.holdSend = true
	b, rec, _ := newTestBirdDrop(t, d)

	path := filepath.Join(t.TempDir(), "notes.txt")
	require.NoError(t, os.WriteFile(path, []byte("hi"), 0o600))
	id, err := b.Send(context.Background(), "office-desktop", path)
	require.NoError(t, err)
	<-d.sendReqs
	rec.nextTransfer(t)
	rec.nextTransfer(t)

	b.Cancel(context.Background(), id)

	select {
	case <-d.sendCanceled:
	case <-time.After(3 * time.Second):
		t.Fatal("the daemon never saw the send stream close, so the offer would not be withdrawn")
	}
	tr := rec.nextTransfer(t)
	assert.Equal(t, BirdDropCanceled, tr.State, "a withdraw ends as canceled, not failed")
	assert.Empty(t, tr.Message, "a withdraw carries no error message")
}

func TestBirdDropReceiveClipboardCopiesText(t *testing.T) {
	d := newBirdDropDaemon()
	d.recvEvents = []*proto.BirddropReceiveEvent{{
		State:         "done",
		Id:            "offer-1",
		Type:          proto.BirddropPayloadType_BIRDDROP_PAYLOAD_TYPE_CLIPBOARD,
		ClipboardText: "ssh deploy@10.0.0.5",
		Bytes:         19,
	}}
	b, rec, desk := newTestBirdDrop(t, d)

	_, err := b.Receive(context.Background(), "offer-1", "")
	require.NoError(t, err)
	req := <-d.recvReqs
	assert.Equal(t, []string{"offer-1"}, req.GetIds(), "only the chosen offer is received")
	assert.Empty(t, req.GetDest(), "clipboard text needs no folder")

	rec.nextTransfer(t)
	tr := rec.nextTransfer(t)
	assert.Equal(t, BirdDropDone, tr.State)
	assert.Equal(t, BirdDropKindClipboard, tr.Kind)
	assert.Equal(t, "ssh deploy@10.0.0.5", tr.ClipboardText, "the text is kept for Copy again")

	desk.mu.Lock()
	assert.Equal(t, []string{"ssh deploy@10.0.0.5"}, desk.copied, "received text lands on the clipboard")
	desk.mu.Unlock()
}

func TestBirdDropSendTextValidation(t *testing.T) {
	b, _, _ := newTestBirdDrop(t, newBirdDropDaemon())
	ctx := context.Background()

	_, err := b.SendText(ctx, "peer", "")
	assert.ErrorIs(t, err, errBirdDropEmptyText)
	_, err = b.SendText(ctx, "peer", "\xff\xfe")
	assert.ErrorIs(t, err, errBirdDropInvalidText)
	_, err = b.SendText(ctx, "peer", strings.Repeat("a", maxBirdDropClipboardBytes+1))
	assert.ErrorIs(t, err, errBirdDropTextTooLarge)
	_, err = b.SendText(ctx, "", "hello")
	assert.ErrorIs(t, err, errBirdDropNoPeer)
	_, err = b.Send(ctx, "peer", "relative/file.txt")
	assert.ErrorIs(t, err, errBirdDropRelativePath)
}

func TestBirdDropShutdownStopsTransfersAndRefusesNewOnes(t *testing.T) {
	d := newBirdDropDaemon()
	d.sendEvents = []*proto.BirddropSendEvent{{State: "waiting"}}
	d.holdSend = true
	b, rec, _ := newTestBirdDrop(t, d)

	path := filepath.Join(t.TempDir(), "a.bin")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	_, err := b.Send(context.Background(), "peer", path)
	require.NoError(t, err)
	<-d.sendReqs
	rec.nextTransfer(t)

	require.NoError(t, b.ServiceShutdown())
	select {
	case <-d.sendCanceled:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown left the send stream open")
	}

	_, err = b.Send(context.Background(), "peer", path)
	assert.ErrorIs(t, err, errBirdDropClosed, "no transfer starts after shutdown")
}

func TestParseCopiedFiles(t *testing.T) {
	uriList := "# copied by Dolphin\r\nfile:///home/shab/My%20Docs/report.pdf\r\nfile://localhost/tmp/a\r\nfile://other-host/share/x\r\nhttps://example.com/f\r\n"
	assert.Equal(t, []string{"/home/shab/My Docs/report.pdf", "/tmp/a"}, parseCopiedFiles(uriList),
		"local file URIs are decoded; comments, remote hosts and web links are skipped")

	gnome := "copy\nfile:///home/shab/Q4-report\nfile:///home/shab/notes.txt"
	assert.Equal(t, []string{"/home/shab/Q4-report", "/home/shab/notes.txt"}, parseCopiedFiles(gnome),
		"the GNOME copy/cut line is skipped")

	assert.Empty(t, parseCopiedFiles("just some text"), "plain text is not a file list")
}

func TestDescribeBirdDropPathSumsFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lyrics")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("12345"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sub", "b.txt"), []byte("123"), 0o600))

	d, err := DescribeBirdDropPath(context.Background(), dir)
	require.NoError(t, err)
	assert.Equal(t, BirdDropKindFolder, d.Kind)
	assert.Equal(t, "lyrics", d.Name)
	assert.Equal(t, int64(8), d.Size, "a folder's size is the sum of its files")
	assert.Equal(t, 2, d.Files, "files in subfolders are counted")
}

func TestReadClipboardPrefersCopiedFiles(t *testing.T) {
	b, _, desk := newTestBirdDrop(t, newBirdDropDaemon())
	file := filepath.Join(t.TempDir(), "report.pdf")
	require.NoError(t, os.WriteFile(file, []byte("pdf"), 0o600))

	desk.clipboard = "file name as text"
	b.clipboardPaths = func(context.Context) ([]string, error) { return []string{file}, nil }
	got := b.ReadClipboard(context.Background())
	require.Len(t, got.Paths, 1, "a copied file is reported as a file")
	assert.Equal(t, "report.pdf", got.Paths[0].Name)
	assert.Empty(t, got.Text, "the text form of a copied file is ignored")

	b.clipboardPaths = func(context.Context) ([]string, error) { return nil, nil }
	got = b.ReadClipboard(context.Background())
	assert.Empty(t, got.Paths)
	assert.Equal(t, "file name as text", got.Text, "plain text is returned when nothing was copied as a file")
}
