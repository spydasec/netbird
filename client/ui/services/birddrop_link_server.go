//go:build !android && !ios && !freebsd && !js

package services

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	birdDropLinkCookie    = "nb_birddrop"
	birdDropLinkPage      = "link.html"
	birdDropLinkMaxJSON   = 4 << 10
	birdDropLinkProgress  = 256 << 10
	birdDropLinkHeartbeat = 20 * time.Second
)

var (
	errLinkUploadShort = errors.New("the upload stopped before the end")
	errLinkUploadLong  = errors.New("the upload is larger than announced")
)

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
		l.mu.Lock()
		ok := l.code != "" &&
			slices.Contains(l.hosts, r.Host) &&
			subtle.ConstantTimeCompare([]byte(code), []byte(l.code)) == 1
		if ok {
			l.touchLocked()
		}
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
		next.ServeHTTP(w, r)
	})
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
	}
	l.mu.Unlock()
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
	if l.srv == nil {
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
	c, err := r.Cookie(birdDropLinkCookie)
	if err != nil {
		return false
	}
	_, ok := l.sessions[c.Value]
	return ok
}

func (l *BirdDropLink) gateLocked(w http.ResponseWriter, r *http.Request, mode BirdDropLinkMode) bool {
	if l.srv == nil {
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
	offer.ID = newTransferID()
	offer.From = l.senderName(r)
	offer.ReceivedUnix = l.now().Unix()

	l.mu.Lock()
	if !l.gateLocked(w, r, BirdDropLinkReceive) {
		l.mu.Unlock()
		return
	}
	if l.pendingLocked() >= birdDropLinkMaxPending {
		l.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "Too many uploads are waiting. Try again soon.")
		return
	}
	o := &linkOffer{offer: offer, changed: make(chan struct{})}
	l.offers[offer.ID] = o
	auto := l.state.AutoAccept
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

func linkOfferFromRequest(req linkOfferRequest) (BirdDropOffer, error) {
	switch req.Kind {
	case "file":
		if err := validLinkName(req.Name); err != nil {
			return BirdDropOffer{}, err
		}
		if req.Size < 0 {
			return BirdDropOffer{}, errors.New("the size is not valid")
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

func (l *BirdDropLink) pendingLocked() int {
	n := 0
	for _, o := range l.offers {
		if !o.state.finished() && o.state != linkUploading {
			n++
		}
	}
	return n
}

func (l *BirdDropLink) senderName(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return "browser"
	}
	ip := ap.Addr().Unmap()
	if name := l.peerName(r.Context(), ip); name != "" {
		return name
	}
	return ip.String()
}

func (l *BirdDropLink) lookup(w http.ResponseWriter, r *http.Request) (*linkOffer, bool) {
	if !l.authorizedLocked(r) {
		writeError(w, http.StatusUnauthorized, "Enter the PIN first.")
		return nil, false
	}
	o, ok := l.offers[r.PathValue("id")]
	if !ok {
		writeError(w, http.StatusNotFound, errBirdDropLinkNoOffer.Error())
		return nil, false
	}
	return o, true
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
		status := linkOfferStatus{State: o.state.String(), Message: o.message}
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
	o.setLocked(linkCanceled)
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
	o.setLocked(linkUploading)
	l.active++
	offer, dest := o.offer, o.dest
	t := l.transferLocked(o)
	l.mu.Unlock()
	l.reportTransfer(t)

	saved, err := l.receive(r, offer, dest, t)

	l.mu.Lock()
	l.active--
	l.touchLocked()
	if err != nil && o.state != linkUploading {
		// Stop canceled it meanwhile and already reported that.
		l.mu.Unlock()
		writeError(w, http.StatusGone, errBirdDropLinkStopped.Error())
		return
	}
	if err != nil {
		o.message = err.Error()
		o.setLocked(linkFailed)
	} else {
		o.savedAs = saved
		o.setLocked(linkDone)
	}
	t = l.transferLocked(o)
	if offer.Kind == BirdDropKindClipboard && err == nil {
		t.ClipboardText = saved
		t.SavedAs = ""
	}
	l.mu.Unlock()
	l.reportTransfer(t)

	if err != nil {
		log.Debugf("birddrop link: upload %s: %v", offer.ID, err)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (l *BirdDropLink) receive(r *http.Request, offer BirdDropOffer, dest string, t BirdDropTransfer) (string, error) {
	if offer.Kind == BirdDropKindClipboard {
		return l.receiveText(r.Body, offer.Size)
	}
	progress := func(n int64) {
		t.State = BirdDropRunning
		t.Transferred = n
		l.reportTransfer(t)
	}
	return writeLinkUpload(dest, offer.Name, r.Body, offer.Size, progress)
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

func (l *BirdDropLink) serveShare(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	if !l.gateLocked(w, r, BirdDropLinkShare) {
		l.mu.Unlock()
		return
	}
	share := l.snapshotLocked().Share
	if share == nil {
		l.mu.Unlock()
		writeError(w, http.StatusNotFound, errBirdDropLinkNoShare.Error())
		return
	}
	l.active++
	l.mu.Unlock()

	err := sendShare(w, r, *share)

	l.mu.Lock()
	l.active--
	l.touchLocked()
	counted := err == nil && l.state.Share != nil && l.state.Share.Path == share.Path
	if counted {
		l.state.Downloads++
	}
	snap := l.snapshotLocked()
	l.mu.Unlock()
	if err != nil {
		log.Debugf("birddrop link: share %s: %v", share.Name, err)
		return
	}
	l.emit(snap)
}

func sendShare(w http.ResponseWriter, r *http.Request, share BirdDropPath) error {
	if share.Kind == BirdDropKindFolder {
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", attachment(share.Name+".zip"))
		return zipFolder(r.Context(), w, share.Path)
	}
	f, err := os.Open(share.Path)
	if err != nil {
		writeError(w, http.StatusGone, "The shared file is no longer there.")
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writeError(w, http.StatusGone, "The shared file is no longer there.")
		return errors.New("shared path is not a regular file")
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", attachment(share.Name))
	http.ServeContent(w, r, "", info.ModTime(), f)
	return r.Context().Err()
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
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
