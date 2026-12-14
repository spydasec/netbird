//go:build !android && !ios && !freebsd && !js

package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/cenkalti/backoff/v4"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/proto"
)

// EventBirdDropOffers carries a BirdDropState whenever the pending offers change.
const EventBirdDropOffers = "netbird:birddrop:offers"

// EventBirdDropTransfer carries a BirdDropTransfer for every progress step of a send or receive.
const EventBirdDropTransfer = "netbird:birddrop:transfer"

// EventBirdDropDropped carries the paths of files dropped on the main window.
const EventBirdDropDropped = "netbird:birddrop:dropped"

// birdDropSendTimeout matches the CLI's default wait for the peer to accept.
const birdDropSendTimeout = 30 * time.Minute

// maxBirdDropHistory bounds the in-memory transfer list; the oldest finished
// entries go first.
const maxBirdDropHistory = 200

// maxBirdDropClipboardBytes matches the daemon's clipboard limit.
const maxBirdDropClipboardBytes = 1 << 20

var (
	errBirdDropNoPeer       = errors.New("choose a peer to send to")
	errBirdDropRelativePath = errors.New("the path must be absolute")
	errBirdDropEmptyText    = errors.New("the clipboard has no text to send")
	errBirdDropInvalidText  = errors.New("the clipboard text is not valid UTF-8")
	errBirdDropTextTooLarge = errors.New("the clipboard text is larger than 1 MiB")
	errBirdDropNoOffer      = errors.New("no offer id given")
	errBirdDropClosed       = errors.New("the app is shutting down")
)

type BirdDropKind string

const (
	BirdDropKindFile      BirdDropKind = "file"
	BirdDropKindFolder    BirdDropKind = "folder"
	BirdDropKindClipboard BirdDropKind = "clipboard"
)

type BirdDropDirection string

const (
	BirdDropSend    BirdDropDirection = "send"
	BirdDropReceive BirdDropDirection = "receive"
)

type BirdDropTransferState string

const (
	BirdDropWaiting  BirdDropTransferState = "waiting"
	BirdDropRunning  BirdDropTransferState = "running"
	BirdDropDone     BirdDropTransferState = "done"
	BirdDropDeclined BirdDropTransferState = "declined"
	BirdDropTimedOut BirdDropTransferState = "timedOut"
	BirdDropCanceled BirdDropTransferState = "canceled"
	BirdDropFailed   BirdDropTransferState = "failed"
)

type BirdDropOffer struct {
	ID           string       `json:"id"`
	Name         string       `json:"name"`
	From         string       `json:"from"`
	Size         int64        `json:"size"`
	Kind         BirdDropKind `json:"kind"`
	ReceivedUnix int64        `json:"receivedUnix"`
}

type BirdDropState struct {
	Connected        bool            `json:"connected"`
	Offers           []BirdDropOffer `json:"offers"`
	ReceivingEnabled bool            `json:"receivingEnabled"`
	BlockedByAdmin   bool            `json:"blockedByAdmin"`
}

type BirdDropTransfer struct {
	ID            string                `json:"id"`
	Direction     BirdDropDirection     `json:"direction"`
	OfferID       string                `json:"offerId,omitempty"`
	Peer          string                `json:"peer"`
	Name          string                `json:"name"`
	Kind          BirdDropKind          `json:"kind"`
	State         BirdDropTransferState `json:"state"`
	Transferred   int64                 `json:"transferred"`
	Total         int64                 `json:"total"`
	SavedAs       string                `json:"savedAs,omitempty"`
	Files         int32                 `json:"files,omitempty"`
	ClipboardText string                `json:"clipboardText,omitempty"`
	Message       string                `json:"message,omitempty"`
}

type BirdDropPath struct {
	Path  string       `json:"path"`
	Name  string       `json:"name"`
	Kind  BirdDropKind `json:"kind"`
	Size  int64        `json:"size"`
	Files int          `json:"files,omitempty"`
}

type BirdDropClipboard struct {
	Paths []BirdDropPath `json:"paths,omitempty"`
	Text  string         `json:"text,omitempty"`
}

type BirdDropDesktop interface {
	ChoosePath(ctx context.Context, title string, folder bool) (string, error)
	ClipboardText() (string, bool)
	SetClipboardText(text string) bool
}

type BirdDrop struct {
	conn           DaemonConn
	emitter        Emitter
	desktop        BirdDropDesktop
	clipboardPaths func(ctx context.Context) ([]string, error)

	mu        sync.Mutex
	state     BirdDropState
	transfers map[string]context.CancelFunc
	history   []BirdDropTransfer
	onNew     func(BirdDropOffer)
	onBlocked func()
	cancel    context.CancelFunc
	closed    bool
	wg        sync.WaitGroup
}

func NewBirdDrop(conn DaemonConn, emitter Emitter, desktop BirdDropDesktop, onNew func(BirdDropOffer)) *BirdDrop {
	return &BirdDrop{
		conn:           conn,
		emitter:        emitter,
		desktop:        desktop,
		onNew:          onNew,
		clipboardPaths: readClipboardPaths,
		state:          BirdDropState{Offers: []BirdDropOffer{}},
		transfers:      make(map[string]context.CancelFunc),
	}
}

func (b *BirdDrop) State(_ context.Context) BirdDropState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return cloneBirdDropState(b.state)
}

// Watch follows the daemon's offer stream until ServiceShutdown. Idempotent.
func (b *BirdDrop) Watch(ctx context.Context) {
	b.mu.Lock()
	if b.cancel != nil || b.closed {
		b.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	b.cancel = cancel
	b.wg.Add(1)
	b.mu.Unlock()

	go b.watchLoop(ctx)
}

// ServiceShutdown is the Wails service hook fired on app exit. It stops the
// offer stream and closes every running transfer, which withdraws pending sends.
func (b *BirdDrop) ServiceShutdown() error {
	b.mu.Lock()
	b.closed = true
	cancel := b.cancel
	b.cancel = nil
	transfers := make([]context.CancelFunc, 0, len(b.transfers))
	for _, c := range b.transfers {
		transfers = append(transfers, c)
	}
	b.mu.Unlock()

	for _, c := range transfers {
		c()
	}
	if cancel != nil {
		cancel()
	}
	b.wg.Wait()
	return nil
}

func (b *BirdDrop) watchLoop(ctx context.Context) {
	defer b.wg.Done()

	bo := backoff.WithContext(&backoff.ExponentialBackOff{
		InitialInterval:     time.Second,
		RandomizationFactor: backoff.DefaultRandomizationFactor,
		Multiplier:          backoff.DefaultMultiplier,
		MaxInterval:         30 * time.Second,
		MaxElapsedTime:      0,
		Stop:                backoff.Stop,
		Clock:               backoff.SystemClock,
	}, ctx)

	// announce stays false until the first snapshot, so offers that were
	// already pending when the app started raise the badge but no window.
	announce := false
	op := func() error {
		err := b.streamOffers(ctx, &announce)
		b.setDisconnected()
		return err
	}
	if err := backoff.Retry(op, bo); err != nil && ctx.Err() == nil {
		log.Errorf("bird drop offer stream ended: %v", err)
	}
}

func (b *BirdDrop) streamOffers(ctx context.Context, announce *bool) error {
	cli, err := b.conn.Client()
	if err != nil {
		return fmt.Errorf("get client: %w", err)
	}
	stream, err := cli.BirddropWatch(ctx, &proto.BirddropWatchRequest{})
	if err != nil {
		return fmt.Errorf("watch offers: %w", err)
	}
	for {
		ev, err := stream.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return backoff.Permanent(ctx.Err())
			}
			return fmt.Errorf("receive offers: %w", err)
		}
		b.applySnapshot(ev, *announce)
		*announce = true
	}
}

func (b *BirdDrop) applySnapshot(ev *proto.BirddropWatchEvent, announce bool) {
	next := BirdDropState{
		Connected:        true,
		Offers:           make([]BirdDropOffer, 0, len(ev.GetItems())),
		ReceivingEnabled: ev.GetReceivingEnabled(),
		BlockedByAdmin:   ev.GetBlockedByAdmin(),
	}
	for _, it := range ev.GetItems() {
		next.Offers = append(next.Offers, offerFromProto(it))
	}

	b.mu.Lock()
	seen := make(map[string]bool, len(b.state.Offers))
	for _, o := range b.state.Offers {
		seen[o.ID] = true
	}
	b.state = next
	onNew := b.onNew
	onBlocked := b.onBlocked
	b.mu.Unlock()

	if next.BlockedByAdmin && onBlocked != nil {
		onBlocked()
	}

	b.emit(EventBirdDropOffers, cloneBirdDropState(next))
	if !announce || onNew == nil {
		return
	}
	for _, o := range next.Offers {
		if !seen[o.ID] {
			onNew(o)
		}
	}
}

func (b *BirdDrop) setDisconnected() {
	b.mu.Lock()
	if !b.state.Connected {
		b.mu.Unlock()
		return
	}
	b.state = BirdDropState{Offers: []BirdDropOffer{}}
	next := cloneBirdDropState(b.state)
	b.mu.Unlock()
	b.emit(EventBirdDropOffers, next)
}

// Send offers a file or folder to peer and returns the transfer id. Progress
// arrives as EventBirdDropTransfer events; Cancel withdraws or stops it.
func (b *BirdDrop) Send(_ context.Context, peer, path string) (string, error) {
	if peer == "" {
		return "", errBirdDropNoPeer
	}
	if !filepath.IsAbs(path) {
		return "", errBirdDropRelativePath
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	kind := BirdDropKindFile
	if info.IsDir() {
		kind = BirdDropKindFolder
	}
	req := &proto.BirddropSendRequest{
		Peer:           peer,
		Path:           path,
		TimeoutSeconds: int64(birdDropSendTimeout.Seconds()),
	}
	return b.startSend(peer, filepath.Base(path), kind, req)
}

func (b *BirdDrop) SendText(_ context.Context, peer, text string) (string, error) {
	if peer == "" {
		return "", errBirdDropNoPeer
	}
	if err := validateBirdDropText(text); err != nil {
		return "", err
	}
	req := &proto.BirddropSendRequest{
		Peer:           peer,
		Type:           proto.BirddropPayloadType_BIRDDROP_PAYLOAD_TYPE_CLIPBOARD,
		ClipboardText:  text,
		TimeoutSeconds: int64(birdDropSendTimeout.Seconds()),
	}
	return b.startSend(peer, "", BirdDropKindClipboard, req)
}

func validateBirdDropText(text string) error {
	switch {
	case text == "":
		return errBirdDropEmptyText
	case !utf8.ValidString(text):
		return errBirdDropInvalidText
	case len(text) > maxBirdDropClipboardBytes:
		return errBirdDropTextTooLarge
	}
	return nil
}

func (b *BirdDrop) startSend(peer, name string, kind BirdDropKind, req *proto.BirddropSendRequest) (string, error) {
	cli, err := b.conn.Client()
	if err != nil {
		return "", err
	}
	id, ctx, err := b.newTransfer()
	if err != nil {
		return "", err
	}
	stream, err := cli.BirddropSend(ctx, req)
	if err != nil {
		b.endTransfer(id)
		b.wg.Done()
		return "", err
	}

	t := BirdDropTransfer{ID: id, Direction: BirdDropSend, Peer: peer, Name: name, Kind: kind, State: BirdDropWaiting}
	b.report(t)

	go func() {
		defer b.wg.Done()
		defer b.endTransfer(id)
		b.followSend(ctx, stream, t)
	}()
	return id, nil
}

func (b *BirdDrop) followSend(ctx context.Context, stream proto.DaemonService_BirddropSendClient, t BirdDropTransfer) {
	for {
		ev, err := stream.Recv()
		if err != nil {
			b.report(endedTransfer(ctx, t, err))
			return
		}
		t.State = sendStateFromDaemon(ev.GetState())
		t.Transferred = ev.GetTransferred()
		t.Total = ev.GetTotal()
		t.Message = ev.GetMessage()
		if name := ev.GetName(); name != "" && t.Kind != BirdDropKindClipboard {
			t.Name = name
		}
		b.report(t)
		if isFinalTransferState(t.State) {
			return
		}
	}
}

func (b *BirdDrop) Receive(_ context.Context, offerID, dest string) (string, error) {
	if offerID == "" {
		return "", errBirdDropNoOffer
	}
	offer, _ := b.offer(offerID)
	if dest != "" && !filepath.IsAbs(dest) {
		return "", errBirdDropRelativePath
	}
	cli, err := b.conn.Client()
	if err != nil {
		return "", err
	}
	id, ctx, err := b.newTransfer()
	if err != nil {
		return "", err
	}
	stream, err := cli.BirddropReceive(ctx, &proto.BirddropReceiveRequest{Ids: []string{offerID}, Dest: dest})
	if err != nil {
		b.endTransfer(id)
		b.wg.Done()
		return "", err
	}

	t := BirdDropTransfer{
		ID:        id,
		Direction: BirdDropReceive,
		OfferID:   offerID,
		Peer:      offer.From,
		Name:      offer.Name,
		Kind:      offer.Kind,
		State:     BirdDropRunning,
		Total:     offer.Size,
	}
	b.report(t)

	go func() {
		defer b.wg.Done()
		defer b.endTransfer(id)
		b.followReceive(ctx, stream, t)
	}()
	return id, nil
}

func (b *BirdDrop) followReceive(ctx context.Context, stream proto.DaemonService_BirddropReceiveClient, t BirdDropTransfer) {
	for {
		ev, err := stream.Recv()
		if errors.Is(err, io.EOF) && t.State == BirdDropDone {
			return
		}
		if err != nil {
			b.report(endedTransfer(ctx, t, err))
			return
		}
		switch ev.GetState() {
		case "receiving":
			t.State = BirdDropRunning
			t.Transferred = ev.GetTransferred()
			t.Total = ev.GetTotal()
		case "done":
			t = b.receivedTransfer(t, ev)
		case "error":
			t.State = BirdDropFailed
			t.Message = ev.GetMessage()
		default:
			continue
		}
		b.report(t)
		if t.State == BirdDropFailed {
			return
		}
	}
}

func (b *BirdDrop) receivedTransfer(t BirdDropTransfer, ev *proto.BirddropReceiveEvent) BirdDropTransfer {
	t.State = BirdDropDone
	t.SavedAs = ev.GetSavedAs()
	t.Files = ev.GetFiles()
	t.Transferred = ev.GetBytes()
	if t.Transferred > 0 {
		t.Total = t.Transferred
	}
	if ev.GetType() != proto.BirddropPayloadType_BIRDDROP_PAYLOAD_TYPE_CLIPBOARD {
		return t
	}
	t.Kind = BirdDropKindClipboard
	t.ClipboardText = ev.GetClipboardText()
	if b.desktop == nil || !b.desktop.SetClipboardText(t.ClipboardText) {
		t.Message = "could not copy the text to the clipboard"
	}
	return t
}

func (b *BirdDrop) Cancel(_ context.Context, transferID string) {
	b.mu.Lock()
	cancel := b.transfers[transferID]
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (b *BirdDrop) Reject(ctx context.Context, offerID string) error {
	if offerID == "" {
		return errBirdDropNoOffer
	}
	cli, err := b.conn.Client()
	if err != nil {
		return err
	}
	_, err = cli.BirddropReject(ctx, &proto.BirddropRejectRequest{Ids: []string{offerID}})
	return err
}

// CopyText puts text on the clipboard, for "Copy again" on received clipboard text.
func (b *BirdDrop) CopyText(_ context.Context, text string) bool {
	return b.desktop != nil && b.desktop.SetClipboardText(text)
}

// ChooseFile opens the system picker for one file and describes it. An empty
// path means the user closed the picker.
func (b *BirdDrop) ChooseFile(ctx context.Context, title string) (BirdDropPath, error) {
	return b.choose(ctx, title, false)
}

// ChooseFolder opens the system picker for one folder and describes it.
func (b *BirdDrop) ChooseFolder(ctx context.Context, title string) (BirdDropPath, error) {
	return b.choose(ctx, title, true)
}

// ChooseSaveFolder opens the system picker for a folder to save into. Unlike
// ChooseFolder it does not walk the folder. An empty result means the user
// closed the picker.
func (b *BirdDrop) ChooseSaveFolder(ctx context.Context, title string) (string, error) {
	if b.desktop == nil {
		return "", errors.New("no file picker available")
	}
	return b.desktop.ChoosePath(ctx, title, true)
}

func (b *BirdDrop) choose(ctx context.Context, title string, folder bool) (BirdDropPath, error) {
	if b.desktop == nil {
		return BirdDropPath{}, errors.New("no file picker available")
	}
	path, err := b.desktop.ChoosePath(ctx, title, folder)
	if err != nil || path == "" {
		return BirdDropPath{}, err
	}
	return DescribeBirdDropPath(ctx, path)
}

// Describe reports the name, kind and size of a dropped or pasted path.
func (b *BirdDrop) Describe(ctx context.Context, path string) (BirdDropPath, error) {
	return DescribeBirdDropPath(ctx, path)
}

// ReadClipboard returns copied files and folders when the clipboard holds
// them, and otherwise its text.
func (b *BirdDrop) ReadClipboard(ctx context.Context) BirdDropClipboard {
	paths, err := b.clipboardPaths(ctx)
	if err != nil {
		log.Debugf("read copied files from the clipboard: %v", err)
	}
	var out BirdDropClipboard
	for _, p := range paths {
		d, err := DescribeBirdDropPath(ctx, p)
		if err != nil {
			log.Debugf("describe copied path: %v", err)
			continue
		}
		out.Paths = append(out.Paths, d)
	}
	if len(out.Paths) > 0 || b.desktop == nil {
		return out
	}
	if text, ok := b.desktop.ClipboardText(); ok {
		out.Text = text
	}
	return out
}

// Reveal opens the file manager at a received file or folder.
func (b *BirdDrop) Reveal(_ context.Context, path string) error {
	if !filepath.IsAbs(path) {
		return errBirdDropRelativePath
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("find %s: %w", filepath.Base(path), err)
	}
	return revealUserFile(path)
}

func (b *BirdDrop) DefaultSaveDir(_ context.Context) string {
	return downloadsDir()
}

func DescribeBirdDropPath(ctx context.Context, path string) (BirdDropPath, error) {
	if !filepath.IsAbs(path) {
		return BirdDropPath{}, errBirdDropRelativePath
	}
	info, err := os.Stat(path)
	if err != nil {
		return BirdDropPath{}, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	out := BirdDropPath{Path: path, Name: filepath.Base(path), Kind: BirdDropKindFile, Size: info.Size()}
	if !info.IsDir() {
		return out, nil
	}
	out.Kind = BirdDropKindFolder
	out.Size = 0
	err = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		out.Size += fi.Size()
		out.Files++
		return nil
	})
	if err != nil {
		return BirdDropPath{}, fmt.Errorf("read folder %s: %w", out.Name, err)
	}
	return out, nil
}

func (b *BirdDrop) newTransfer() (string, context.Context, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return "", nil, errBirdDropClosed
	}
	ctx, cancel := context.WithCancel(context.Background())
	id := newTransferID()
	b.transfers[id] = cancel
	b.wg.Add(1)
	return id, ctx, nil
}

func (b *BirdDrop) endTransfer(id string) {
	b.mu.Lock()
	cancel := b.transfers[id]
	delete(b.transfers, id)
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (b *BirdDrop) offer(id string) (BirdDropOffer, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, o := range b.state.Offers {
		if o.ID == id {
			return o, true
		}
	}
	return BirdDropOffer{ID: id}, false
}

func (b *BirdDrop) Transfers(_ context.Context) []BirdDropTransfer {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.history)
}

func (b *BirdDrop) ClearFinished(_ context.Context) []BirdDropTransfer {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.history = slices.DeleteFunc(b.history, func(t BirdDropTransfer) bool {
		return isFinalTransferState(t.State)
	})
	return slices.Clone(b.history)
}

func (b *BirdDrop) blockedByAdmin() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state.BlockedByAdmin
}

func BirdDropReporter(b *BirdDrop) func(BirdDropTransfer) {
	return b.report
}

func (b *BirdDrop) report(t BirdDropTransfer) {
	b.mu.Lock()
	b.recordLocked(t)
	b.mu.Unlock()
	b.emit(EventBirdDropTransfer, t)
}

func (b *BirdDrop) recordLocked(t BirdDropTransfer) {
	if i := slices.IndexFunc(b.history, func(h BirdDropTransfer) bool { return h.ID == t.ID }); i >= 0 {
		b.history[i] = t
		return
	}
	b.history = slices.Insert(b.history, 0, t)
	for i := len(b.history) - 1; i >= 0 && len(b.history) > maxBirdDropHistory; i-- {
		if isFinalTransferState(b.history[i].State) {
			b.history = slices.Delete(b.history, i, i+1)
		}
	}
}

func (b *BirdDrop) emit(name string, data any) {
	if b.emitter != nil {
		b.emitter.Emit(name, data)
	}
}

func newTransferID() string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func endedTransfer(ctx context.Context, t BirdDropTransfer, err error) BirdDropTransfer {
	if ctx.Err() != nil || status.Code(err) == codes.Canceled {
		t.State = BirdDropCanceled
		t.Message = ""
		return t
	}
	if errors.Is(err, io.EOF) {
		if isFinalTransferState(t.State) {
			return t
		}
		t.State = BirdDropFailed
		t.Message = "the transfer ended unexpectedly"
		return t
	}
	t.State = BirdDropFailed
	t.Message = status.Convert(err).Message()
	return t
}

func sendStateFromDaemon(s string) BirdDropTransferState {
	switch s {
	case "waiting":
		return BirdDropWaiting
	case "transferring":
		return BirdDropRunning
	case "delivered":
		return BirdDropDone
	case "declined":
		return BirdDropDeclined
	case "timed_out":
		return BirdDropTimedOut
	case "canceled":
		return BirdDropCanceled
	default:
		return BirdDropFailed
	}
}

func isFinalTransferState(s BirdDropTransferState) bool {
	return s != BirdDropWaiting && s != BirdDropRunning
}

func offerFromProto(it *proto.BirddropOffer) BirdDropOffer {
	kind := BirdDropKindFile
	switch {
	case it.GetType() == proto.BirddropPayloadType_BIRDDROP_PAYLOAD_TYPE_CLIPBOARD:
		kind = BirdDropKindClipboard
	case it.GetIsDir() || it.GetType() == proto.BirddropPayloadType_BIRDDROP_PAYLOAD_TYPE_DIRECTORY:
		kind = BirdDropKindFolder
	}
	return BirdDropOffer{
		ID:           it.GetId(),
		Name:         it.GetName(),
		From:         it.GetFrom(),
		Size:         it.GetSize(),
		Kind:         kind,
		ReceivedUnix: it.GetReceivedUnix(),
	}
}

func cloneBirdDropState(s BirdDropState) BirdDropState {
	s.Offers = append([]BirdDropOffer{}, s.Offers...)
	return s
}
