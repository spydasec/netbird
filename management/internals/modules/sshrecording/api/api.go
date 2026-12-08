package api

import (
	"context"
	"net/http"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/live"
	"github.com/netbirdio/netbird/management/internals/modules/sshrecording/metadata"
)

type API struct {
	meta   metadata.Store
	live   *live.Hub
	logger *log.Logger

	livePingInterval time.Duration
	livePingTimeout  time.Duration
	viewerExpiry     func(context.Context) time.Time
}

func New(meta metadata.Store, liveHub *live.Hub, logger *log.Logger) *API {
	return &API{
		meta:             meta,
		live:             liveHub,
		logger:           logger,
		livePingInterval: defaultLivePingInterval,
		livePingTimeout:  defaultLivePingTimeout,
	}
}

func (a *API) WithViewerExpiry(fn func(context.Context) time.Time) *API {
	a.viewerExpiry = fn
	return a
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/sessions/{id}/live", a.liveSession)
	return mux
}
