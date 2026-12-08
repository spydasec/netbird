package groupsetting

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

type body struct {
	Enabled bool     `json:"enabled"`
	Groups  []string `json:"groups"`
}

func RegisterEndpoints(m *Manager, router *mux.Router, path string) {
	router.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		s, err := m.Get(r.Context(), userAuth.AccountId, userAuth.UserId)
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		util.WriteJSONObject(r.Context(), w, body{Enabled: s.Enabled, Groups: s.Groups})
	}).Methods("GET", "OPTIONS")

	router.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		var req body
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "invalid request body"), w)
			return
		}
		s, err := m.Update(r.Context(), userAuth.AccountId, userAuth.UserId, req.Enabled, req.Groups)
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		util.WriteJSONObject(r.Context(), w, body{Enabled: s.Enabled, Groups: s.Groups})
	}).Methods("PUT", "OPTIONS")
}
