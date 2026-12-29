package sshrecording

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/crypt"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/metadata"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/storage"
	"github.com/netbirdio/netbird/management/server/activity"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
	sshuserhash "github.com/netbirdio/netbird/shared/sshauth"
)

const (
	defaultPageSize = 50
	maxPageSize     = 100
	maxPage         = 1_000_000
)

var viewerRoles = map[types.UserRole]bool{
	types.UserRoleOwner:   true,
	types.UserRoleAdmin:   true,
	types.UserRoleAuditor: true,
}

type sessionsHandler struct {
	m           *Module
	permissions permissions.Manager
	events      activity.Store
	tickets     *liveTickets
	liveAPI     http.Handler
}

func (h *sessionsHandler) register(router *mux.Router) error {
	router.HandleFunc("/ssh-recording/sessions", h.list).Methods("GET", "OPTIONS")
	router.HandleFunc("/ssh-recording/sessions/{sessionId}", h.get).Methods("GET", "OPTIONS")
	router.HandleFunc("/ssh-recording/sessions/{sessionId}/recording", h.recording).Methods("GET", "OPTIONS")
	return h.registerLive(router)
}

func (h *sessionsHandler) authorize(w http.ResponseWriter, r *http.Request) (accountID, userID string, ok bool) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return "", "", false
	}
	if err := h.mayView(r.Context(), userAuth.AccountId, userAuth.UserId); err != nil {
		util.WriteError(r.Context(), err, w)
		return "", "", false
	}
	return userAuth.AccountId, userAuth.UserId, true
}

// mayView checks that the user may watch the account's recordings.
func (h *sessionsHandler) mayView(ctx context.Context, accountID, userID string) error {
	allowed, ctx, err := h.permissions.ValidateUserPermissions(ctx, accountID, userID, modules.Events, operations.Read)
	if err != nil {
		return status.NewPermissionValidationError(err)
	}
	user, err := h.m.store.GetUserByUserID(ctx, store.LockingStrengthNone, userID)
	if !allowed || err != nil || !viewerRoles[user.Role] {
		return status.NewPermissionDeniedError()
	}
	return nil
}

func (h *sessionsHandler) list(w http.ResponseWriter, r *http.Request) {
	accountID, _, ok := h.authorize(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	filter, page, pageSize, err := parseSessionFilter(r.URL.Query())
	if err != nil {
		util.WriteError(ctx, status.Errorf(status.InvalidArgument, "%v", err), w)
		return
	}
	filter.AccountID = accountID

	users, err := h.accountUsers(ctx, accountID)
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}
	if filter.Query != "" {
		filter.QueryUserHashes = users.hashesMatching(filter.Query)
	}

	sessions, total, err := h.m.meta.ListSessions(ctx, filter)
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}
	data := make([]api.SSHSession, 0, len(sessions))
	for _, s := range sessions {
		data = append(data, toAPISession(s, users))
	}
	util.WriteJSONObject(ctx, w, api.SSHSessionsResponse{
		Data:         data,
		Page:         page,
		PageSize:     pageSize,
		TotalRecords: total,
		TotalPages:   (total + pageSize - 1) / pageSize,
	})
}

func (h *sessionsHandler) get(w http.ResponseWriter, r *http.Request) {
	accountID, _, ok := h.authorize(w, r)
	if !ok {
		return
	}
	s, err := h.session(r.Context(), accountID, mux.Vars(r)["sessionId"])
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	users, err := h.accountUsers(r.Context(), accountID)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, toAPISession(s, users))
}

func (h *sessionsHandler) recording(w http.ResponseWriter, r *http.Request) {
	accountID, userID, ok := h.authorize(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	s, err := h.session(ctx, accountID, mux.Vars(r)["sessionId"])
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}
	f, err := h.m.storage.OpenReader(s.ID)
	if err != nil {
		log.WithContext(ctx).Errorf("open SSH recording %s: %v", s.ID, err)
		util.WriteError(ctx, status.Errorf(status.Internal, "recording unavailable"), w)
		return
	}
	defer f.Close()

	h.audit(ctx, accountID, userID, s)
	w.Header().Set("Content-Type", "application/x-asciicast")
	w.Header().Set("Cache-Control", "no-store")
	rec := &readErrRecorder{r: crypt.NewStreamReader(f, h.m.gcm)}
	if _, err := io.Copy(w, rec); err != nil && rec.err == nil {
		log.WithContext(ctx).Debugf("stream SSH recording %s: %v", s.ID, err)
		return
	}
	err = rec.err
	if err == nil || (errors.Is(err, crypt.ErrIncomplete) && s.Status != metadata.StatusCompleted) {
		return
	}
	log.WithContext(ctx).Warnf("SSH recording %s failed verification: %v", s.ID, err)
	panic(http.ErrAbortHandler)
}

type readErrRecorder struct {
	r   io.Reader
	err error
}

func (r *readErrRecorder) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = err
	}
	return n, err
}

func (h *sessionsHandler) session(ctx context.Context, accountID, id string) (*metadata.Session, error) {
	if !storage.ValidSessionID(id) {
		return nil, status.Errorf(status.NotFound, "session not found")
	}
	s, err := h.m.meta.GetSession(ctx, id)
	if errors.Is(err, metadata.ErrNotFound) || (err == nil && s.AccountID != accountID) {
		return nil, status.Errorf(status.NotFound, "session not found")
	}
	return s, err
}

func (h *sessionsHandler) audit(ctx context.Context, accountID, userID string, s *metadata.Session) {
	if h.events == nil {
		return
	}
	_, err := h.events.Save(ctx, &activity.Event{
		Timestamp:   time.Now().UTC(),
		Activity:    activity.SSHRecordingViewed,
		InitiatorID: userID,
		TargetID:    s.ID,
		AccountID:   accountID,
		Meta:        map[string]any{"peer_name": s.PeerName, "os_username": s.OSUsername, "started_at": s.StartedAt},
	})
	if err != nil {
		log.WithContext(ctx).Warnf("failed to audit SSH recording view: %v", err)
	}
}

type accountUsers map[string]*types.User

func (h *sessionsHandler) accountUsers(ctx context.Context, accountID string) (accountUsers, error) {
	users, err := h.m.store.GetAccountUsers(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, err
	}
	out := make(accountUsers, len(users))
	for _, u := range users {
		if hash, err := sshuserhash.HashUserID(u.Id); err == nil {
			out[hash.String()] = u
		}
	}
	return out, nil
}

func (u accountUsers) hashesMatching(query string) []string {
	query = strings.ToLower(query)
	var hashes []string
	for hash, user := range u {
		if strings.Contains(strings.ToLower(user.Name), query) || strings.Contains(strings.ToLower(user.Email), query) {
			hashes = append(hashes, hash)
		}
	}
	return hashes
}

func toAPISession(s *metadata.Session, users accountUsers) api.SSHSession {
	out := api.SSHSession{
		Id: s.ID, PeerId: s.PeerID, PeerName: s.PeerName, PeerIp: s.PeerIP,
		SourcePeerId: s.SourcePeerID, SourcePeerName: s.SourcePeerName, SourcePeerIp: s.SourcePeerIP,
		OsUsername: s.OSUsername, StartedAt: s.StartedAt, EndedAt: s.EndedAt,
		Cols: s.Cols, Rows: s.Rows, Status: api.SSHSessionStatus(s.Status),
	}
	if s.ExitCode != nil {
		code := int(*s.ExitCode)
		out.ExitCode = &code
	}
	if u, ok := users[s.UserIDHash]; ok {
		out.UserId, out.UserName, out.UserEmail = u.Id, u.Name, u.Email
	}
	return out
}

func parseSessionFilter(q url.Values) (metadata.ListFilter, int, int, error) {
	page, err := intParam(q, "page", 1, 1, maxPage)
	if err != nil {
		return metadata.ListFilter{}, 0, 0, err
	}
	pageSize, err := intParam(q, "page_size", defaultPageSize, 1, maxPageSize)
	if err != nil {
		return metadata.ListFilter{}, 0, 0, err
	}
	f := metadata.ListFilter{Query: strings.TrimSpace(q.Get("search")), Limit: pageSize, Offset: (page - 1) * pageSize}
	for _, st := range strings.Split(q.Get("status"), ",") {
		switch st = strings.TrimSpace(st); st {
		case "":
		case metadata.StatusRecording, metadata.StatusCompleted, metadata.StatusInterrupted, metadata.StatusFailed:
			f.Statuses = append(f.Statuses, st)
		default:
			return metadata.ListFilter{}, 0, 0, errors.New("invalid status " + st)
		}
	}
	if f.After, err = timeParam(q, "start_date"); err != nil {
		return metadata.ListFilter{}, 0, 0, err
	}
	if f.Before, err = timeParam(q, "end_date"); err != nil {
		return metadata.ListFilter{}, 0, 0, err
	}
	return f, page, pageSize, nil
}

func intParam(q url.Values, name string, def, lo, hi int) (int, error) {
	v := q.Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, errors.New("invalid " + name)
	}
	return n, nil
}

func timeParam(q url.Values, name string) (time.Time, error) {
	v := q.Get(name)
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, errors.New("invalid " + name)
	}
	return t.UTC(), nil
}
