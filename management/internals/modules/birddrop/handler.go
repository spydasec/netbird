package birddrop

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

func RegisterEndpoints(m *Manager, router *mux.Router) {
	h := &handler{manager: m}
	router.HandleFunc("/birddrop/settings", h.get).Methods("GET", "OPTIONS")
	router.HandleFunc("/birddrop/settings", h.update).Methods("PUT", "OPTIONS")
}

type handler struct {
	manager *Manager
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	s, err := h.manager.Get(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, toAPI(s))
}

func (h *handler) update(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	var req api.BirdDropSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "invalid request body"), w)
		return
	}
	s, err := h.manager.Update(r.Context(), userAuth.AccountId, userAuth.UserId, req.Enabled, req.Groups)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, toAPI(s))
}

func toAPI(s *Settings) api.BirdDropSettings {
	return api.BirdDropSettings{Enabled: s.Enabled, Groups: s.Groups}
}
