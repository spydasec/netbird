package notifications

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gorilla/mux"
	openapi_types "github.com/oapi-codegen/runtime/types"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	"github.com/netbirdio/netbird/management/server/activity"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const maxRequestBody = 64 << 10

type handler struct {
	m           *Module
	permissions permissions.Manager
	events      activity.Store
}

func (h *handler) register(router *mux.Router) {
	router.HandleFunc("/integrations/notifications/types", h.types).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/notifications/channels", h.list).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/notifications/channels", h.create).Methods("POST", "OPTIONS")
	router.HandleFunc("/integrations/notifications/channels/{channelId}", h.get).Methods("GET", "OPTIONS")
	router.HandleFunc("/integrations/notifications/channels/{channelId}", h.update).Methods("PUT", "OPTIONS")
	router.HandleFunc("/integrations/notifications/channels/{channelId}", h.remove).Methods("DELETE", "OPTIONS")
}

func (h *handler) authorize(w http.ResponseWriter, r *http.Request, op operations.Operation) (accountID, userID string, ok bool) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return "", "", false
	}
	allowed, ctx, err := h.permissions.ValidateUserPermissions(r.Context(), userAuth.AccountId, userAuth.UserId, modules.Settings, op)
	if err != nil {
		util.WriteError(ctx, status.NewPermissionValidationError(err), w)
		return "", "", false
	}
	if !allowed {
		util.WriteError(ctx, status.NewPermissionDeniedError(), w)
		return "", "", false
	}
	return userAuth.AccountId, userAuth.UserId, true
}

func (h *handler) types(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.authorize(w, r, operations.Read); !ok {
		return
	}
	out := make(api.NotificationTypeEntry, len(eventDescriptions))
	for t, d := range eventDescriptions {
		out[string(t)] = d
	}
	util.WriteJSONObject(r.Context(), w, out)
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	accountID, _, ok := h.authorize(w, r, operations.Read)
	if !ok {
		return
	}
	channels, err := h.m.channels.list(r.Context(), accountID)
	if err != nil {
		writeError(r.Context(), w, err)
		return
	}
	out := make([]api.NotificationChannelResponse, 0, len(channels))
	for _, c := range channels {
		out = append(out, toResponse(c))
	}
	util.WriteJSONObject(r.Context(), w, out)
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) {
	accountID, _, ok := h.authorize(w, r, operations.Read)
	if !ok {
		return
	}
	c, err := h.m.channels.get(r.Context(), accountID, mux.Vars(r)["channelId"])
	if err != nil {
		writeError(r.Context(), w, err)
		return
	}
	util.WriteJSONObject(r.Context(), w, toResponse(c))
}

func (h *handler) create(w http.ResponseWriter, r *http.Request) {
	accountID, userID, ok := h.authorize(w, r, operations.Create)
	if !ok {
		return
	}
	c, err := decodeChannel(r)
	if err != nil {
		writeError(r.Context(), w, err)
		return
	}
	c.ID, c.AccountID = newChannelID(), accountID
	if err := h.save(r.Context(), c, nil); err != nil {
		writeError(r.Context(), w, err)
		return
	}
	h.audit(r.Context(), accountID, userID, c, activity.NotificationChannelCreated)
	util.WriteJSONObject(r.Context(), w, toResponse(c))
}

func (h *handler) update(w http.ResponseWriter, r *http.Request) {
	accountID, userID, ok := h.authorize(w, r, operations.Update)
	if !ok {
		return
	}
	stored, err := h.m.channels.get(r.Context(), accountID, mux.Vars(r)["channelId"])
	if err != nil {
		writeError(r.Context(), w, err)
		return
	}
	c, err := decodeChannel(r)
	if err != nil {
		writeError(r.Context(), w, err)
		return
	}
	if c.Type != stored.Type {
		writeError(r.Context(), w, invalidf("a channel's type cannot change"))
		return
	}
	c.ID, c.AccountID = stored.ID, accountID
	if err := h.save(r.Context(), c, stored); err != nil {
		writeError(r.Context(), w, err)
		return
	}
	h.audit(r.Context(), accountID, userID, c, activity.NotificationChannelUpdated)
	util.WriteJSONObject(r.Context(), w, toResponse(c))
}

func (h *handler) remove(w http.ResponseWriter, r *http.Request) {
	accountID, userID, ok := h.authorize(w, r, operations.Delete)
	if !ok {
		return
	}
	stored, err := h.m.channels.get(r.Context(), accountID, mux.Vars(r)["channelId"])
	if err != nil {
		writeError(r.Context(), w, err)
		return
	}
	if err := h.m.channels.delete(r.Context(), accountID, stored.ID); err != nil {
		writeError(r.Context(), w, err)
		return
	}
	h.m.dispatch.forget(stored.ID)
	h.audit(r.Context(), accountID, userID, stored, activity.NotificationChannelDeleted)
	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}

func (h *handler) save(ctx context.Context, c, stored *Channel) error {
	if c.Target != nil {
		if stored != nil {
			c.Target.mergeMasked(stored.Target)
		}
		if c.Target.hasMasked() {
			return invalidf("enter the secrets again: they are not kept when the destination changes")
		}
	}
	if err := c.validate(validateOptions{allowPrivate: h.m.allowPrivate, emailAvailable: h.m.mailer != nil}); err != nil {
		return err
	}
	if stored == nil {
		return h.m.channels.create(ctx, c)
	}
	return h.m.channels.update(ctx, c)
}

func decodeChannel(r *http.Request) (*Channel, error) {
	var req api.NotificationChannelRequest
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxRequestBody))
	if err := dec.Decode(&req); err != nil {
		return nil, invalidf("couldn't parse the request body")
	}
	c := &Channel{Type: ChannelType(req.Type), Enabled: req.Enabled, EventTypes: make([]EventType, 0, len(req.EventTypes))}
	for _, t := range req.EventTypes {
		if !slices.Contains(cloudOnlyEvents, EventType(t)) && !slices.Contains(c.EventTypes, EventType(t)) {
			c.EventTypes = append(c.EventTypes, EventType(t))
		}
	}
	if req.Target != nil {
		raw, err := req.Target.MarshalJSON()
		if err != nil {
			return nil, invalidf("invalid target")
		}
		c.Target = &Target{}
		if err := json.Unmarshal(raw, c.Target); err != nil {
			return nil, invalidf("invalid target")
		}
	}
	return c, nil
}

func toResponse(c *Channel) api.NotificationChannelResponse {
	id := c.ID
	out := api.NotificationChannelResponse{
		Id:         &id,
		Type:       api.NotificationChannelType(c.Type),
		Enabled:    c.Enabled,
		EventTypes: make([]api.NotificationEventType, 0, len(c.EventTypes)),
	}
	for _, t := range c.EventTypes {
		out.EventTypes = append(out.EventTypes, api.NotificationEventType(t))
	}
	t := c.maskedTarget()
	if t == nil {
		return out
	}
	target := &api.NotificationChannelResponse_Target{}
	var err error
	switch c.Type {
	case ChannelEmail:
		emails := make([]openapi_types.Email, 0, len(t.Emails))
		for _, e := range t.Emails {
			emails = append(emails, openapi_types.Email(e))
		}
		err = target.FromEmailTarget(api.EmailTarget{Emails: emails})
	case ChannelSlack:
		err = target.FromSlackTarget(api.SlackTarget{Url: t.URL})
	case ChannelDiscord:
		err = target.FromDiscordTarget(api.DiscordTarget{Url: t.URL})
	case ChannelTeams:
		err = target.FromTeamsTarget(api.TeamsTarget{Url: t.URL})
	case ChannelTelegram:
		err = target.FromTelegramTarget(api.TelegramTarget{BotToken: t.BotToken, ChatId: t.ChatID})
	case ChannelNtfy:
		n := api.NtfyTarget{Url: t.URL}
		if t.Token != "" {
			n.Token = &t.Token
		}
		err = target.FromNtfyTarget(n)
	case ChannelGotify:
		err = target.FromGotifyTarget(api.GotifyTarget{Url: t.URL, Token: t.Token})
	case ChannelGoogleChat:
		err = target.FromGoogleChatTarget(api.GoogleChatTarget{Url: t.URL})
	case ChannelMattermost:
		err = target.FromMattermostTarget(api.MattermostTarget{Url: t.URL})
	case ChannelRocketChat:
		err = target.FromRocketChatTarget(api.RocketChatTarget{Url: t.URL})
	default:
		w := api.WebhookTarget{Url: t.URL}
		if len(t.Headers) > 0 {
			w.Headers = &t.Headers
		}
		err = target.FromWebhookTarget(w)
	}
	if err == nil {
		out.Target = target
	}
	return out
}

func writeError(ctx context.Context, w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNotFound):
		err = status.Errorf(status.NotFound, "notification channel not found")
	case errors.Is(err, errInvalid):
		err = status.Errorf(status.InvalidArgument, "%s", strings.TrimPrefix(err.Error(), errInvalid.Error()+": "))
	}
	util.WriteError(ctx, err, w)
}

func (h *handler) audit(ctx context.Context, accountID, userID string, c *Channel, code activity.Activity) {
	if h.events == nil {
		return
	}
	_, err := h.events.Save(ctx, &activity.Event{
		Timestamp:   time.Now().UTC(),
		Activity:    code,
		InitiatorID: userID,
		TargetID:    c.ID,
		AccountID:   accountID,
		Meta:        auditMeta(c),
	})
	if err != nil {
		log.WithContext(ctx).Warnf("failed to store notification channel event: %v", err)
	}
}

func auditMeta(c *Channel) map[string]any {
	meta := map[string]any{"type": string(c.Type)}
	if c.Target == nil {
		return meta
	}
	if c.Type == ChannelEmail {
		meta["recipients"] = len(c.Target.Emails)
	} else if u, err := url.Parse(c.Target.URL); err == nil {
		meta["host"] = u.Host
	}
	return meta
}
