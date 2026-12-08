package birddrop

import (
	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/groupsetting"
)

// RegisterEndpoints adds the BirdDrop settings endpoints to the /api router.
func RegisterEndpoints(m *Manager, router *mux.Router) {
	groupsetting.RegisterEndpoints(m.Manager, router, "/birddrop/settings")
}
