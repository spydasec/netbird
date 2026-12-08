package sshrecording

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"

	recorderapi "github.com/netbirdio/netbird/management/internals/modules/sshrecording/api"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/metadata"
	"github.com/netbirdio/netbird/management/server/http/middleware/bypass"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	// liveTicketTTL is how long a ticket waits to be used. Browsers cannot send the
	// Authorization header on a WebSocket, so the ticket stands in for it, once.
	liveTicketTTL = 30 * time.Second
	// maxLiveView ends a live view after this long; the viewer opens a new one to
	// continue, which checks their access again.
	maxLiveView = time.Hour
	livePath    = "/ssh-recording/live/"
)

type liveTicket struct {
	accountID string
	userID    string
	sessionID string
	expires   time.Time
}

type liveTickets struct {
	mu      sync.Mutex
	tickets map[string]liveTicket
	now     func() time.Time
}

func newLiveTickets() *liveTickets {
	return &liveTickets{tickets: make(map[string]liveTicket), now: time.Now}
}

func (l *liveTickets) issue(accountID, userID, sessionID string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(raw)

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for k, t := range l.tickets {
		if now.After(t.expires) {
			delete(l.tickets, k)
		}
	}
	l.tickets[id] = liveTicket{accountID: accountID, userID: userID, sessionID: sessionID, expires: now.Add(liveTicketTTL)}
	return id, nil
}

// consume returns a ticket and invalidates it; an unknown or expired ticket is refused.
func (l *liveTickets) consume(id string) (liveTicket, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t, ok := l.tickets[id]
	delete(l.tickets, id)
	if !ok || l.now().After(t.expires) {
		return liveTicket{}, false
	}
	return t, true
}

type liveTicketResponse struct {
	Ticket string `json:"ticket"`
}

func (h *sessionsHandler) registerLive(router *mux.Router) error {
	if err := bypass.AddBypassPath("/api" + livePath + "*"); err != nil {
		return err
	}
	router.HandleFunc("/ssh-recording/sessions/{sessionId}/live-ticket", h.issueLiveTicket).Methods("POST", "OPTIONS")
	router.HandleFunc(livePath+"{ticket}", h.serveLive).Methods("GET")
	return nil
}

// issueLiveTicket lets a viewer open the live view of a session that is recording.
func (h *sessionsHandler) issueLiveTicket(w http.ResponseWriter, r *http.Request) {
	accountID, userID, ok := h.authorize(w, r)
	if !ok {
		return
	}
	s, err := h.session(r.Context(), accountID, mux.Vars(r)["sessionId"])
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	if s.Status != metadata.StatusRecording {
		util.WriteError(r.Context(), status.Errorf(status.PreconditionFailed, "session is not recording"), w)
		return
	}
	ticket, err := h.tickets.issue(accountID, userID, s.ID)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, liveTicketResponse{Ticket: ticket})
}

// serveLive streams a session over a WebSocket to the holder of a live ticket. It
// skips the login middleware, so the ticket is the only authorization.
func (h *sessionsHandler) serveLive(w http.ResponseWriter, r *http.Request) {
	t, ok := h.tickets.consume(mux.Vars(r)["ticket"])
	if !ok {
		http.Error(w, "invalid or expired live ticket", http.StatusUnauthorized)
		return
	}
	if err := h.mayView(r.Context(), t.accountID, t.userID); err != nil {
		http.Error(w, "not allowed to view recordings", http.StatusForbidden)
		return
	}
	s, err := h.session(r.Context(), t.accountID, t.sessionID)
	if err != nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	h.audit(r.Context(), t.accountID, t.userID, s)
	log.WithContext(r.Context()).Debugf("SSH recording: live view of session %s by user %s", s.ID, t.userID)

	// The recorder's live handler does the streaming; it serves /api/sessions/{id}/live.
	inner := r.Clone(r.Context())
	inner.URL.Path = "/api/sessions/" + s.ID + "/live"
	h.liveAPI.ServeHTTP(w, inner)
}

func newLiveAPI(m *Module) http.Handler {
	return recorderapi.New(m.meta, m.live, log.StandardLogger()).
		WithViewerExpiry(func(context.Context) time.Time { return time.Now().Add(maxLiveView) }).
		Handler()
}
