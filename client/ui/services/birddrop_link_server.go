//go:build !android && !ios && !freebsd && !js

package services

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	birdDropLinkCookie    = "nb_birddrop"
	birdDropLinkPage      = "link.html"
	birdDropLinkMaxJSON   = 4 << 10
	birdDropLinkProgress  = 256 << 10
	birdDropLinkHeartbeat = 20 * time.Second
	birdDropLinkStall     = time.Minute
	birdDropLinkCSP       = "default-src 'self'; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; " +
		"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

var (
	errLinkUploadShort = errors.New("the upload stopped before the end")
	errLinkUploadLong  = errors.New("the upload is larger than announced")
	errLinkTooLarge    = errors.New("the file is larger than 64 GiB")
)

var publicUploadErrors = []error{
	errLinkUploadShort, errLinkUploadLong, errLinkBadName,
	errBirdDropTextTooLarge, errBirdDropEmptyText, errBirdDropInvalidText,
}

type linkGenKey struct{}

type linkInfo struct {
	Name        string        `json:"name"`
	Mode        string        `json:"mode"`
	PINRequired bool          `json:"pinRequired"`
	PINLocked   bool          `json:"pinLocked"`
	Authorized  bool          `json:"authorized"`
	Share       *BirdDropPath `json:"share,omitempty"`
	ShareText   string        `json:"shareText,omitempty"`
}

type linkOfferRequest struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Kind string `json:"kind"`
}

type linkOfferStatus struct {
	State   string `json:"state"`
	Message string `json:"message,omitempty"`
}

func (l *BirdDropLink) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{code}", l.redirectToPage)
	mux.HandleFunc("GET /{code}/{$}", l.servePage)
	mux.HandleFunc("GET /{code}/assets/{file...}", l.serveAsset)
	mux.HandleFunc("GET /{code}/api/info", l.serveInfo)
	mux.HandleFunc("POST /{code}/api/pin", l.servePIN)
	mux.HandleFunc("POST /{code}/api/offers", l.serveNewOffer)
	mux.HandleFunc("GET /{code}/api/offers/{id}/events", l.serveOfferEvents)
	mux.HandleFunc("PUT /{code}/api/offers/{id}", l.serveUpload)
	mux.HandleFunc("DELETE /{code}/api/offers/{id}", l.serveCancel)
	mux.HandleFunc("GET /{code}/api/share", l.serveShare)
	return l.admit(mux)
}

func (l *BirdDropLink) admit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		from, fromOK := remoteIP(r)
		l.mu.Lock()
		ok := l.code != "" &&
			slices.Contains(l.hosts, r.Host) &&
			fromOK && l.onOverlayLocked(from) &&
			subtle.ConstantTimeCompare([]byte(code), []byte(l.code)) == 1
		gen := l.gen
		l.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", birdDropLinkCSP)
		if !sameOrigin(r) {
			writeError(w, http.StatusForbidden, "This request came from another site.")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), linkGenKey{}, gen)))
	})
}

func remoteIP(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

func (l *BirdDropLink) onOverlayLocked(ip netip.Addr) bool {
	for _, p := range l.overlay {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func sameOrigin(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
		return false
	}
	return true
}

func (l *BirdDropLink) liveLocked(r *http.Request) bool {
	gen, _ := r.Context().Value(linkGenKey{}).(uint64)
	return l.srv != nil && l.gen == gen
}

func (l *BirdDropLink) redirectToPage(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/"+r.PathValue("code")+"/", http.StatusFound)
}

func (l *BirdDropLink) servePage(w http.ResponseWriter, r *http.Request) {
	if l.web == nil {
		http.Error(w, "The link page is missing from this build.", http.StatusServiceUnavailable)
		return
	}
	http.ServeFileFS(w, r, l.web, birdDropLinkPage)
}

func (l *BirdDropLink) serveAsset(w http.ResponseWriter, r *http.Request) {
	name := path.Join("assets", r.PathValue("file"))
	if l.web == nil || !fs.ValidPath(name) {
		http.NotFound(w, r)
		return
	}
	if info, err := fs.Stat(l.web, name); err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	http.ServeFileFS(w, r, l.web, name)
}

func (l *BirdDropLink) serveInfo(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	if !l.liveLocked(r) {
		l.mu.Unlock()
		writeError(w, http.StatusGone, errBirdDropLinkStopped.Error())
		return
	}
	authorized := l.authorizedLocked(r)
	info := linkInfo{
		Name:        l.self,
		Mode:        string(l.state.Mode),
		PINRequired: l.state.RequirePIN,
		PINLocked:   l.state.PINLocked,
		Authorized:  authorized,
	}
	if authorized {
		info.Share = l.snapshotLocked().Share
		info.ShareText = l.state.ShareText
		l.touchLocked()
	}
	l.mu.Unlock()
	if info.Share != nil {
		// The browser needs the name and size, not where it is on this computer.
		info.Share.Path = ""
	}
	writeJSON(w, http.StatusOK, info)
}

func (l *BirdDropLink) servePIN(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PIN string `json:"pin"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	l.mu.Lock()
	if !l.liveLocked(r) {
		l.mu.Unlock()
		writeError(w, http.StatusGone, errBirdDropLinkStopped.Error())
		return
	}
	if l.state.PINLocked {
		l.mu.Unlock()
		writeError(w, http.StatusLocked, "Too many wrong PINs. Ask for a new PIN.")
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.PIN), []byte(l.state.PIN)) != 1 {
		l.tries++
		locked := l.tries >= birdDropLinkPINTries
		l.state.PINLocked = locked
		snap := l.snapshotLocked()
		l.mu.Unlock()
		if locked {
			l.emit(snap)
		}
		writeError(w, http.StatusForbidden, "Wrong PIN.")
		return
	}
	session, err := randomCode()
	if err != nil {
		l.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "Could not start a session.")
		return
	}
	l.sessions[session] = struct{}{}
	l.touchLocked()
	code := l.code
	l.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     birdDropLinkCookie,
		Value:    session,
		Path:     "/" + code + "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (l *BirdDropLink) authorizedLocked(r *http.Request) bool {
	if !l.state.RequirePIN {
		return true
	}
	return l.sessionLocked(r) != ""
}

func (l *BirdDropLink) sessionLocked(r *http.Request) string {
	c, err := r.Cookie(birdDropLinkCookie)
	if err != nil {
		return ""
	}
	if _, ok := l.sessions[c.Value]; !ok {
		return ""
	}
	return c.Value
}

func (l *BirdDropLink) gateLocked(w http.ResponseWriter, r *http.Request, mode BirdDropLinkMode) bool {
	if !l.liveLocked(r) {
		writeError(w, http.StatusGone, errBirdDropLinkStopped.Error())
		return false
	}
	if !l.authorizedLocked(r) {
		writeError(w, http.StatusUnauthorized, "Enter the PIN first.")
		return false
	}
	if l.state.Mode != mode {
		writeError(w, http.StatusConflict, "This link is not open for that.")
		return false
	}
	l.touchLocked()
	return true
}

func (l *BirdDropLink) serveNewOffer(w http.ResponseWriter, r *http.Request) {
	var req linkOfferRequest
	if !readJSON(w, r, &req) {
		return
	}
	offer, err := linkOfferFromRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// The peer lookup asks the daemon, so only authorized senders cause it.
	l.mu.Lock()
	ok := l.gateLocked(w, r, BirdDropLinkReceive)
	l.mu.Unlock()
	if !ok {
		return
	}
	offer.ID = newTransferID()
	offer.From = l.senderName(r)
	offer.ReceivedUnix = l.now().Unix()

	l.mu.Lock()
	if !l.gateLocked(w, r, BirdDropLinkReceive) {
		l.mu.Unlock()
		return
	}
	if msg := l.refuseOfferLocked(); msg != "" {
		l.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, msg)
		return
	}
	o := &linkOffer{offer: offer, changed: make(chan struct{})}
	if o.ownerSession = l.sessionLocked(r); o.ownerSession == "" {
		o.ownerIP, _ = remoteIP(r)
	}
	l.offers[offer.ID] = o
	l.recent = append(l.recent, l.now())
	// Text would replace the clipboard, so it always asks.
	auto := l.state.AutoAccept && offer.Kind != BirdDropKindClipboard && l.fitsLocked(offer, l.saveDir)
	var accepted *BirdDropTransfer
	if auto {
		t := l.acceptLocked(o, l.saveDir)
		accepted = &t
	}
	snap := l.snapshotLocked()
	l.mu.Unlock()

	if accepted != nil {
		l.reportTransfer(*accepted)
	} else if l.onNew != nil {
		l.onNew(offer)
	}
	l.emit(snap)
	writeJSON(w, http.StatusCreated, map[string]string{"id": offer.ID})
}

// refuseOfferLocked bounds open uploads, remembered offers and the rate of new
// ones, each of which can open a window on the desktop.
func (l *BirdDropLink) refuseOfferLocked() string {
	cutoff := l.now().Add(-time.Minute)
	l.recent = slices.DeleteFunc(l.recent, func(t time.Time) bool { return t.Before(cutoff) })
	switch {
	case l.openLocked() >= birdDropLinkMaxOpen, len(l.offers) >= birdDropLinkMaxOffers:
		return "Too many uploads are waiting. Try again soon."
	case len(l.recent) >= birdDropLinkOfferRate:
		return "Too many uploads in a short time. Try again in a minute."
	}
	return ""
}

func linkOfferFromRequest(req linkOfferRequest) (BirdDropOffer, error) {
	switch req.Kind {
	case "file":
		if err := validLinkName(req.Name); err != nil {
			return BirdDropOffer{}, err
		}
		if req.Size < 0 {
			return BirdDropOffer{}, errors.New("the size is not valid")
		}
		if req.Size > birdDropLinkMaxSize {
			return BirdDropOffer{}, errLinkTooLarge
		}
		return BirdDropOffer{Name: req.Name, Size: req.Size, Kind: BirdDropKindFile}, nil
	case "text":
		if req.Size <= 0 || req.Size > maxBirdDropClipboardBytes {
			return BirdDropOffer{}, errBirdDropTextTooLarge
		}
		return BirdDropOffer{Name: "Text", Size: req.Size, Kind: BirdDropKindClipboard}, nil
	default:
		return BirdDropOffer{}, errors.New("send a file or text")
	}
}

func (l *BirdDropLink) openLocked() int {
	n := 0
	for _, o := range l.offers {
		if !o.state.finished() {
			n++
		}
	}
	return n
}

func (l *BirdDropLink) senderName(r *http.Request) string {
	ip, ok := remoteIP(r)
	if !ok {
		return "browser"
	}
	if name := l.peerName(r.Context(), ip); name != "" {
		return name
	}
	return ip.String()
}

// lookup finds an offer made by the same browser session (or, without a PIN,
// the same address) as this request.
func (l *BirdDropLink) lookup(w http.ResponseWriter, r *http.Request) (*linkOffer, bool) {
	if !l.liveLocked(r) {
		writeError(w, http.StatusGone, errBirdDropLinkStopped.Error())
		return nil, false
	}
	if !l.authorizedLocked(r) {
		writeError(w, http.StatusUnauthorized, "Enter the PIN first.")
		return nil, false
	}
	o, ok := l.offers[r.PathValue("id")]
	if !ok || !l.ownsLocked(o, r) {
		writeError(w, http.StatusNotFound, errBirdDropLinkNoOffer.Error())
		return nil, false
	}
	l.touchLocked()
	return o, true
}

func (l *BirdDropLink) ownsLocked(o *linkOffer, r *http.Request) bool {
	if o.ownerSession != "" {
		return l.sessionLocked(r) == o.ownerSession
	}
	ip, ok := remoteIP(r)
	return ok && o.ownerIP.IsValid() && ip == o.ownerIP
}

func (l *BirdDropLink) serveOfferEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "Streaming is not available.")
		return
	}
	l.mu.Lock()
	o, ok := l.lookup(w, r)
	l.mu.Unlock()
	if !ok {
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	heartbeat := time.NewTicker(birdDropLinkHeartbeat)
	defer heartbeat.Stop()
	for {
		l.mu.Lock()
		status := linkOfferStatus{State: o.state.String(), Message: o.public}
		changed := o.changed
		finished := o.state.finished()
		l.mu.Unlock()

		data, _ := json.Marshal(status)
		if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
			return
		}
		flusher.Flush()
		if finished {
			return
		}
		if !waitForChange(r, changed, heartbeat.C, w, flusher) {
			return
		}
	}
}

func waitForChange(r *http.Request, changed <-chan struct{}, beat <-chan time.Time, w io.Writer, f http.Flusher) bool {
	for {
		select {
		case <-changed:
			return true
		case <-r.Context().Done():
			return false
		case <-beat:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return false
			}
			f.Flush()
		}
	}
}

func (l *BirdDropLink) serveCancel(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	o, ok := l.lookup(w, r)
	if !ok {
		l.mu.Unlock()
		return
	}
	if o.state.finished() || o.state == linkUploading {
		l.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	o.message = "The sender canceled."
	o.public = o.message
	l.setOfferLocked(o, linkCanceled)
	var t *BirdDropTransfer
	if o.transferID != "" {
		tr := l.transferLocked(o)
		t = &tr
	}
	snap := l.snapshotLocked()
	l.mu.Unlock()
	if t != nil {
		l.reportTransfer(*t)
	}
	l.emit(snap)
	w.WriteHeader(http.StatusNoContent)
}

func (l *BirdDropLink) serveUpload(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	o, ok := l.lookup(w, r)
	if !ok {
		l.mu.Unlock()
		return
	}
	if o.state != linkAccepted {
		l.mu.Unlock()
		writeError(w, http.StatusConflict, "This upload has not been accepted.")
		return
	}
	l.setOfferLocked(o, linkUploading)
	l.active++
	offer, dest := o.offer, o.dest
	t := l.transferLocked(o)
	l.mu.Unlock()
	l.reportTransfer(t)

	saved, err := l.receive(w, r, offer, dest, t)

	l.mu.Lock()
	l.active--
	l.touchLocked()
	if o.state != linkUploading {
		// Stop canceled it meanwhile and already reported that, so a file
		// that still finished is not kept.
		l.mu.Unlock()
		if err == nil && offer.Kind != BirdDropKindClipboard {
			if rerr := os.Remove(saved); rerr != nil {
				log.Debugf("birddrop link: remove canceled upload: %v", rerr)
			}
		}
		writeError(w, http.StatusGone, errBirdDropLinkStopped.Error())
		return
	}
	if err != nil {
		o.message = err.Error()
		o.public = publicUploadError(err)
		l.setOfferLocked(o, linkFailed)
	} else {
		o.savedAs = saved
		l.setOfferLocked(o, linkDone)
	}
	t = l.transferLocked(o)
	if offer.Kind == BirdDropKindClipboard && err == nil {
		t.ClipboardText = saved
		t.SavedAs = ""
	}
	public := o.public
	l.mu.Unlock()
	l.reportTransfer(t)

	if err != nil {
		log.Debugf("birddrop link: upload %s: %v", offer.ID, err)
		writeError(w, http.StatusBadRequest, public)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func publicUploadError(err error) string {
	for _, known := range publicUploadErrors {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	if errors.Is(err, syscall.ENOSPC) {
		return "The computer ran out of space."
	}
	return "The computer could not save it."
}

func (l *BirdDropLink) receive(w http.ResponseWriter, r *http.Request, offer BirdDropOffer, dest string, t BirdDropTransfer) (string, error) {
	body := &stallReader{r: r.Body, rc: http.NewResponseController(w)}
	if offer.Kind == BirdDropKindClipboard {
		return l.receiveText(body, offer.Size)
	}
	progress := func(n int64) {
		t.State = BirdDropRunning
		t.Transferred = n
		l.reportTransfer(t)
	}
	return writeLinkUpload(dest, offer.Name, body, offer.Size, progress)
}

func (l *BirdDropLink) receiveText(body io.Reader, size int64) (string, error) {
	buf, err := io.ReadAll(io.LimitReader(body, size+1))
	if err != nil {
		return "", err
	}
	if int64(len(buf)) != size {
		return "", errLinkUploadShort
	}
	text := string(buf)
	if err := validateBirdDropText(text); err != nil {
		return "", err
	}
	if l.desktop != nil && !l.desktop.SetClipboardText(text) {
		log.Debugf("birddrop link: could not set the clipboard")
	}
	return text, nil
}

type stallReader struct {
	r  io.Reader
	rc *http.ResponseController
}

func (s *stallReader) Read(p []byte) (int, error) {
	if err := s.rc.SetReadDeadline(time.Now().Add(birdDropLinkStall)); err != nil {
		log.Tracef("birddrop link: set read deadline: %v", err)
	}
	return s.r.Read(p)
}

type stallWriter struct {
	http.ResponseWriter
	rc *http.ResponseController
}

func (s *stallWriter) Write(p []byte) (int, error) {
	if err := s.rc.SetWriteDeadline(time.Now().Add(birdDropLinkStall)); err != nil {
		log.Tracef("birddrop link: set write deadline: %v", err)
	}
	return s.ResponseWriter.Write(p)
}

func (l *BirdDropLink) serveShare(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	if !l.gateLocked(w, r, BirdDropLinkShare) {
		l.mu.Unlock()
		return
	}
	share := l.share
	if share == nil {
		l.mu.Unlock()
		writeError(w, http.StatusNotFound, errBirdDropLinkNoShare.Error())
		return
	}
	l.active++
	l.mu.Unlock()

	err := sendShare(&stallWriter{ResponseWriter: w, rc: http.NewResponseController(w)}, r, share)

	l.mu.Lock()
	l.active--
	l.touchLocked()
	counted := err == nil && l.share == share
	if counted {
		l.state.Downloads++
	}
	snap := l.snapshotLocked()
	l.mu.Unlock()
	if err != nil {
		log.Debugf("birddrop link: share %s: %v", share.desc.Name, err)
		return
	}
	l.emit(snap)
}

func sendShare(w http.ResponseWriter, r *http.Request, share *linkShare) error {
	if share.root != nil {
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", attachment(share.desc.Name+".zip"))
		return zipFolder(r.Context(), w, share.root, share.desc.Name)
	}
	info, err := share.file.Stat()
	if err != nil {
		writeError(w, http.StatusGone, "The shared file is no longer available.")
		return err
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", attachment(share.desc.Name))
	http.ServeContent(w, r, "", info.ModTime(), io.NewSectionReader(share.file, 0, info.Size()))
	return r.Context().Err()
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Send JSON.")
		return false
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, birdDropLinkMaxJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "The request is not valid.")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Debugf("birddrop link: write response: %v", err)
	}
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
