//go:build !android && !ios && !freebsd && !js

package services

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/proto"
)

const EventBirdDropLink = "netbird:birddrop:link"

const (
	// birdDropLinkPort matches the port management opens for Bird Drop groups.
	birdDropLinkPort = 47475
	birdDropLinkIdle = 15 * time.Minute
	// birdDropLinkMaxOpen bounds uploads waiting or running at once.
	birdDropLinkMaxOpen  = 3
	birdDropLinkPINTries = 5
	// birdDropLinkMaxSize matches the limit for transfers between peers.
	birdDropLinkMaxSize = 64 << 30
	// An accepted upload that has not started by then is dropped.
	birdDropLinkStartWait = 2 * time.Minute
	// Finished offers stay this long so a reconnecting page still sees the result.
	birdDropLinkKeepDone  = 30 * time.Second
	birdDropLinkMaxOffers = 32
	// birdDropLinkOfferRate bounds new offers per minute, each of which can
	// open a window on the desktop.
	birdDropLinkOfferRate = 10
)

var (
	errBirdDropLinkStopped  = errors.New("the link is not running")
	errBirdDropLinkNoIP     = errors.New("this computer has no NetBird address yet")
	errBirdDropLinkNoOffer  = errors.New("that upload is no longer waiting")
	errBirdDropLinkNoFolder = errors.New("choose a folder to save into")
	errBirdDropLinkNoShare  = errors.New("choose something to share")
	errBirdDropLinkNoSpace  = errors.New("there is not enough free space in the save folder")
	errBirdDropLinkBlocked  = errors.New("your NetBird administrator turned Bird Drop off for this computer")
)

type BirdDropLinkMode string

const (
	BirdDropLinkReceive BirdDropLinkMode = "receive"
	BirdDropLinkShare   BirdDropLinkMode = "share"
)

type BirdDropLinkState struct {
	Running    bool             `json:"running"`
	Mode       BirdDropLinkMode `json:"mode"`
	URL        string           `json:"url"`
	RequirePIN bool             `json:"requirePin"`
	PIN        string           `json:"pin"`
	PINLocked  bool             `json:"pinLocked"`
	AutoAccept bool             `json:"autoAccept"`
	Share      *BirdDropPath    `json:"share,omitempty"`
	ShareText  string           `json:"shareText,omitempty"`
	Downloads  int              `json:"downloads"`
	Offers     []BirdDropOffer  `json:"offers"`
}

type linkOfferState int

const (
	linkPending linkOfferState = iota
	linkAccepted
	linkUploading
	linkRejected
	linkCanceled
	linkDone
	linkFailed
)

func (s linkOfferState) String() string {
	return [...]string{"pending", "accepted", "uploading", "rejected", "canceled", "done", "failed"}[s]
}

func (s linkOfferState) finished() bool { return s >= linkRejected }

type linkOffer struct {
	offer        BirdDropOffer
	state        linkOfferState
	dest         string
	transferID   string
	message      string
	public       string
	savedAs      string
	ownerSession string
	ownerIP      netip.Addr
	expiry       *time.Timer
	changed      chan struct{}
}

type linkShare struct {
	desc BirdDropPath
	file *os.File
	root *os.Root
}

func (s *linkShare) close() {
	if s == nil {
		return
	}
	if s.file != nil {
		_ = s.file.Close()
	}
	if s.root != nil {
		_ = s.root.Close()
	}
}

func (o *linkOffer) setLocked(s linkOfferState) {
	o.state = s
	close(o.changed)
	o.changed = make(chan struct{})
}

type BirdDropLink struct {
	conn      DaemonConn
	emitter   Emitter
	desktop   BirdDropDesktop
	web       fs.FS
	report    func(BirdDropTransfer)
	onNew     func(BirdDropOffer)
	port      int
	listen    func(network, addr string) (net.Listener, error)
	now       func() time.Time
	free      func(dir string) (uint64, bool)
	startWait time.Duration
	keepDone  time.Duration

	blocked func() bool

	mu       sync.Mutex
	state    BirdDropLinkState
	gen      uint64
	code     string
	self     string
	hosts    []string
	overlay  []netip.Prefix
	sessions map[string]struct{}
	tries    int
	offers   map[string]*linkOffer
	recent   []time.Time
	share    *linkShare
	active   int
	srv      *http.Server
	idle     *time.Timer
	saveDir  string
	wg       sync.WaitGroup
}

// LinkBirdDropBlocking stops the link and refuses to start it while an
// administrator has Bird Drop turned off for this computer.
func LinkBirdDropBlocking(b *BirdDrop, l *BirdDropLink) {
	b.mu.Lock()
	b.onBlocked = l.Stop
	b.mu.Unlock()
	l.mu.Lock()
	l.blocked = b.blockedByAdmin
	l.mu.Unlock()
}

func NewBirdDropLink(conn DaemonConn, emitter Emitter, desktop BirdDropDesktop, web fs.FS,
	report func(BirdDropTransfer), onNew func(BirdDropOffer)) *BirdDropLink {
	return &BirdDropLink{
		conn:      conn,
		emitter:   emitter,
		desktop:   desktop,
		web:       web,
		report:    report,
		onNew:     onNew,
		port:      birdDropLinkPort,
		listen:    net.Listen,
		now:       time.Now,
		free:      freeBytes,
		startWait: birdDropLinkStartWait,
		keepDone:  birdDropLinkKeepDone,
		state:     BirdDropLinkState{Offers: []BirdDropOffer{}},
	}
}

func (l *BirdDropLink) State(_ context.Context) BirdDropLinkState {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.snapshotLocked()
}

func (l *BirdDropLink) Start(ctx context.Context, saveDir string) (BirdDropLinkState, error) {
	return l.start(ctx, BirdDropLinkReceive, saveDir)
}

func (l *BirdDropLink) StartShare(ctx context.Context) (BirdDropLinkState, error) {
	return l.start(ctx, BirdDropLinkShare, "")
}

func (l *BirdDropLink) start(ctx context.Context, mode BirdDropLinkMode, saveDir string) (BirdDropLinkState, error) {
	l.Stop()

	l.mu.Lock()
	blocked := l.blocked
	l.mu.Unlock()
	if blocked != nil && blocked() {
		return BirdDropLinkState{}, errBirdDropLinkBlocked
	}

	prefixes, self, err := l.localPeer(ctx)
	if err != nil {
		return BirdDropLinkState{}, err
	}
	code, err := randomCode()
	if err != nil {
		return BirdDropLinkState{}, err
	}
	pin, err := randomPIN()
	if err != nil {
		return BirdDropLinkState{}, err
	}

	ips := make([]netip.Addr, 0, len(prefixes))
	for _, p := range prefixes {
		ips = append(ips, p.Addr())
	}
	listeners, hosts, err := l.bind(ips)
	if err != nil {
		return BirdDropLinkState{}, err
	}

	srv := &http.Server{
		Handler:           l.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       time.Minute,
	}

	l.mu.Lock()
	l.gen++
	l.code = code
	l.self = self
	l.hosts = hosts
	l.overlay = make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		l.overlay = append(l.overlay, p.Masked())
	}
	l.recent = nil
	l.sessions = make(map[string]struct{})
	l.tries = 0
	l.offers = make(map[string]*linkOffer)
	l.saveDir = saveDir
	l.srv = srv
	l.state = BirdDropLinkState{
		Running:    true,
		Mode:       mode,
		URL:        "http://" + hosts[0] + "/" + code + "/",
		RequirePIN: true,
		PIN:        pin,
		Offers:     []BirdDropOffer{},
	}
	l.idle = time.AfterFunc(birdDropLinkIdle, l.idleStop)
	snap := l.snapshotLocked()
	l.mu.Unlock()

	for _, ln := range listeners {
		l.wg.Add(1)
		go func(ln net.Listener) {
			defer l.wg.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Debugf("birddrop link: serve %s: %v", ln.Addr(), err)
			}
		}(ln)
	}
	l.emit(snap)
	return snap, nil
}

func (l *BirdDropLink) bind(ips []netip.Addr) ([]net.Listener, []string, error) {
	var listeners []net.Listener
	var hosts []string
	var firstErr error
	for _, ip := range ips {
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(l.port))
		ln, err := l.listen("tcp", addr)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		listeners = append(listeners, ln)
		hosts = append(hosts, ln.Addr().String())
	}
	if len(listeners) == 0 {
		return nil, nil, fmt.Errorf("listen on the NetBird address: %w", firstErr)
	}
	return listeners, hosts, nil
}

func (l *BirdDropLink) localPeer(ctx context.Context) ([]netip.Prefix, string, error) {
	cli, err := l.conn.Client()
	if err != nil {
		return nil, "", err
	}
	resp, err := cli.Status(ctx, &proto.StatusRequest{GetFullPeerStatus: true})
	if err != nil {
		return nil, "", fmt.Errorf("read NetBird status: %w", err)
	}
	local := resp.GetFullStatus().GetLocalPeerState()
	var prefixes []netip.Prefix
	for _, s := range []string{local.GetIP(), local.GetIpv6()} {
		if p, ok := parseOverlayPrefix(s); ok {
			prefixes = append(prefixes, p)
		}
	}
	if len(prefixes) == 0 || !prefixes[0].Addr().Is4() {
		return nil, "", errBirdDropLinkNoIP
	}
	return prefixes, shortPeerName(local.GetFqdn()), nil
}

func parseOverlayPrefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	ip := p.Addr().Unmap()
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(ip, p.Bits()), true
}

func parseOverlayIP(s string) (netip.Addr, bool) {
	if s == "" {
		return netip.Addr{}, false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Unmap(), true
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func (l *BirdDropLink) Stop() {
	l.mu.Lock()
	srv := l.srv
	if srv == nil {
		l.mu.Unlock()
		return
	}
	l.srv = nil
	if l.idle != nil {
		l.idle.Stop()
		l.idle = nil
	}
	var canceled []BirdDropTransfer
	for _, o := range l.offers {
		if o.state.finished() {
			continue
		}
		o.message = "The link was closed."
		o.public = o.message
		l.setOfferLocked(o, linkCanceled)
		if o.transferID != "" {
			canceled = append(canceled, l.transferLocked(o))
		}
	}
	share := l.share
	l.share = nil
	l.offers = nil
	l.sessions = nil
	l.recent = nil
	l.code = ""
	l.hosts = nil
	l.overlay = nil
	l.state = BirdDropLinkState{Offers: []BirdDropOffer{}}
	snap := l.snapshotLocked()
	l.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		_ = srv.Close()
	}
	l.wg.Wait()
	share.close()

	for _, t := range canceled {
		l.reportTransfer(t)
	}
	l.emit(snap)
}

func (l *BirdDropLink) ServiceShutdown() error {
	l.Stop()
	return nil
}

func (l *BirdDropLink) idleStop() {
	l.mu.Lock()
	busy := l.active > 0
	if busy && l.idle != nil {
		l.idle.Reset(birdDropLinkIdle)
	}
	l.mu.Unlock()
	if !busy {
		l.Stop()
	}
}

func (l *BirdDropLink) touchLocked() {
	if l.idle != nil {
		l.idle.Reset(birdDropLinkIdle)
	}
}

func (l *BirdDropLink) SetRequirePIN(_ context.Context, on bool) BirdDropLinkState {
	return l.update(func() { l.state.RequirePIN = on })
}

func (l *BirdDropLink) NewPIN(_ context.Context) (BirdDropLinkState, error) {
	pin, err := randomPIN()
	if err != nil {
		return BirdDropLinkState{}, err
	}
	return l.update(func() {
		l.state.PIN = pin
		l.state.PINLocked = false
		l.tries = 0
		l.sessions = make(map[string]struct{})
	}), nil
}

func (l *BirdDropLink) SetAutoAccept(_ context.Context, on bool, saveDir string) (BirdDropLinkState, error) {
	if on && !filepath.IsAbs(saveDir) {
		return BirdDropLinkState{}, errBirdDropLinkNoFolder
	}
	return l.update(func() {
		l.state.AutoAccept = on
		if on {
			l.saveDir = saveDir
		}
	}), nil
}

func (l *BirdDropLink) Share(ctx context.Context, path string) (BirdDropLinkState, error) {
	d, err := DescribeBirdDropPath(ctx, path)
	if err != nil {
		return BirdDropLinkState{}, err
	}
	share, err := openLinkShare(d)
	if err != nil {
		return BirdDropLinkState{}, err
	}
	return l.setShare(share, ""), nil
}

func openLinkShare(d BirdDropPath) (*linkShare, error) {
	if d.Kind == BirdDropKindFolder {
		root, err := os.OpenRoot(d.Path)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", d.Name, err)
		}
		return &linkShare{desc: d, root: root}, nil
	}
	f, err := os.OpenFile(d.Path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", d.Name, err)
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", d.Name)
	}
	return &linkShare{desc: d, file: f}, nil
}

func (l *BirdDropLink) ShareText(_ context.Context, text string) (BirdDropLinkState, error) {
	if err := validateBirdDropText(text); err != nil {
		return BirdDropLinkState{}, err
	}
	return l.setShare(nil, text), nil
}

func (l *BirdDropLink) ClearShare(_ context.Context) BirdDropLinkState {
	return l.setShare(nil, "")
}

func (l *BirdDropLink) setShare(share *linkShare, text string) BirdDropLinkState {
	l.mu.Lock()
	old := share
	if l.srv != nil {
		old = l.share
		l.share = share
		l.state.Share = nil
		if share != nil {
			d := share.desc
			l.state.Share = &d
		}
		l.state.ShareText = text
		l.state.Downloads = 0
	}
	snap := l.snapshotLocked()
	l.mu.Unlock()
	old.close()
	l.emit(snap)
	return snap
}

func (l *BirdDropLink) update(fn func()) BirdDropLinkState {
	l.mu.Lock()
	if l.srv != nil {
		fn()
	}
	snap := l.snapshotLocked()
	l.mu.Unlock()
	l.emit(snap)
	return snap
}

func (l *BirdDropLink) Accept(_ context.Context, offerID, dest string) error {
	l.mu.Lock()
	o, ok := l.offers[offerID]
	if !ok || o.state != linkPending {
		l.mu.Unlock()
		return errBirdDropLinkNoOffer
	}
	if o.offer.Kind != BirdDropKindClipboard && !filepath.IsAbs(dest) {
		l.mu.Unlock()
		return errBirdDropLinkNoFolder
	}
	if !l.fitsLocked(o.offer, dest) {
		l.mu.Unlock()
		return errBirdDropLinkNoSpace
	}
	t := l.acceptLocked(o, dest)
	snap := l.snapshotLocked()
	l.mu.Unlock()
	l.reportTransfer(t)
	l.emit(snap)
	return nil
}

func (l *BirdDropLink) acceptLocked(o *linkOffer, dest string) BirdDropTransfer {
	o.dest = dest
	o.transferID = newTransferID()
	l.setOfferLocked(o, linkAccepted)
	o.expiry = time.AfterFunc(l.startWait, func() { l.expire(o) })
	return l.transferLocked(o)
}

func (l *BirdDropLink) fitsLocked(offer BirdDropOffer, dest string) bool {
	if offer.Kind == BirdDropKindClipboard {
		return true
	}
	free, ok := l.free(dest)
	if !ok {
		return true
	}
	need := uint64(offer.Size)
	for _, o := range l.offers {
		if o.state == linkAccepted || o.state == linkUploading {
			need += uint64(o.offer.Size)
		}
	}
	return need <= free
}

func (l *BirdDropLink) expire(o *linkOffer) {
	l.mu.Lock()
	if o.state != linkAccepted {
		l.mu.Unlock()
		return
	}
	o.message = "The upload did not start in time."
	o.public = o.message
	l.setOfferLocked(o, linkFailed)
	t := l.transferLocked(o)
	l.mu.Unlock()
	l.reportTransfer(t)
}

// setOfferLocked moves an offer on, and forgets it a little after it ends.
func (l *BirdDropLink) setOfferLocked(o *linkOffer, s linkOfferState) {
	o.setLocked(s)
	if s != linkAccepted && o.expiry != nil {
		o.expiry.Stop()
		o.expiry = nil
	}
	if !s.finished() {
		return
	}
	offers := l.offers
	time.AfterFunc(l.keepDone, func() {
		l.mu.Lock()
		if offers != nil && offers[o.offer.ID] == o {
			delete(offers, o.offer.ID)
		}
		l.mu.Unlock()
	})
}

func (l *BirdDropLink) Reject(_ context.Context, offerID string) error {
	l.mu.Lock()
	o, ok := l.offers[offerID]
	if !ok || o.state != linkPending {
		l.mu.Unlock()
		return errBirdDropLinkNoOffer
	}
	l.setOfferLocked(o, linkRejected)
	snap := l.snapshotLocked()
	l.mu.Unlock()
	l.emit(snap)
	return nil
}

func (l *BirdDropLink) transferLocked(o *linkOffer) BirdDropTransfer {
	t := BirdDropTransfer{
		ID:        o.transferID,
		Direction: BirdDropReceive,
		OfferID:   o.offer.ID,
		Peer:      o.offer.From,
		Name:      o.offer.Name,
		Kind:      o.offer.Kind,
		Total:     o.offer.Size,
		SavedAs:   o.savedAs,
		Message:   o.message,
	}
	switch o.state {
	case linkAccepted:
		t.State = BirdDropWaiting
	case linkUploading:
		t.State = BirdDropRunning
	case linkDone:
		t.State = BirdDropDone
		t.Transferred = o.offer.Size
	case linkRejected:
		t.State = BirdDropDeclined
	case linkCanceled:
		t.State = BirdDropCanceled
	default:
		t.State = BirdDropFailed
	}
	return t
}

func (l *BirdDropLink) snapshotLocked() BirdDropLinkState {
	s := l.state
	s.Offers = []BirdDropOffer{}
	for _, o := range l.offers {
		if o.state == linkPending {
			s.Offers = append(s.Offers, o.offer)
		}
	}
	slices.SortFunc(s.Offers, func(a, b BirdDropOffer) int { return int(a.ReceivedUnix - b.ReceivedUnix) })
	if s.Share != nil {
		share := *s.Share
		s.Share = &share
	}
	return s
}

func (l *BirdDropLink) emit(s BirdDropLinkState) {
	if l.emitter != nil {
		l.emitter.Emit(EventBirdDropLink, s)
	}
}

func (l *BirdDropLink) reportTransfer(t BirdDropTransfer) {
	if l.report != nil {
		l.report(t)
	}
}

func (l *BirdDropLink) peerName(ctx context.Context, ip netip.Addr) string {
	cli, err := l.conn.Client()
	if err != nil {
		return ""
	}
	resp, err := cli.Status(ctx, &proto.StatusRequest{GetFullPeerStatus: true})
	if err != nil {
		log.Debugf("birddrop link: read peers: %v", err)
		return ""
	}
	for _, p := range resp.GetFullStatus().GetPeers() {
		for _, s := range []string{p.GetIP(), p.GetIpv6()} {
			if pip, ok := parseOverlayIP(s); ok && pip == ip {
				return shortPeerName(p.GetFqdn())
			}
		}
	}
	return ""
}

func shortPeerName(fqdn string) string {
	name, _, _ := strings.Cut(strings.TrimSuffix(fqdn, "."), ".")
	return name
}

func randomCode() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("make link code: %w", err)
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)), nil
}

func randomPIN() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return "", fmt.Errorf("make PIN: %w", err)
	}
	return fmt.Sprintf("%04d", n.Int64()), nil
}
