package trafficevents

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/permissions"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/modules"
	"github.com/netbirdio/netbird/management/internals/modules/permissions/operations"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const (
	defaultPageSize = 100
	maxPageSize     = 1000
	maxPage         = 1_000_000
)

type handler struct {
	events      *eventStore
	store       store.Store
	permissions permissions.Manager
}

func (h *handler) register(router *mux.Router) {
	router.HandleFunc("/events/network-traffic", h.list).Methods("GET", "OPTIONS")
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	allowed, ctx, err := h.permissions.ValidateUserPermissions(r.Context(), userAuth.AccountId, userAuth.UserId, modules.Events, operations.Read)
	if err != nil {
		util.WriteError(ctx, status.NewPermissionValidationError(err), w)
		return
	}
	if !allowed {
		util.WriteError(ctx, status.NewPermissionDeniedError(), w)
		return
	}

	filter, err := parseFilter(r.URL.Query())
	if err != nil {
		util.WriteError(ctx, status.Errorf(status.InvalidArgument, "%v", err), w)
		return
	}

	// User names and emails are looked up here rather than stored with every flow.
	users, err := h.store.GetAccountUsers(ctx, store.LockingStrengthNone, userAuth.AccountId)
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}
	if filter.Search != "" {
		filter.SearchUserIDs = matchingUserIDs(users, filter.Search)
	}

	records, total, err := h.events.list(ctx, userAuth.AccountId, filter)
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}

	byID := make(map[string]*types.User, len(users))
	for _, u := range users {
		byID[u.Id] = u
	}
	data := make([]api.NetworkTrafficEvent, 0, len(records))
	for i := range records {
		data = append(data, toAPIEvent(&records[i], byID[records[i].UserID]))
	}
	util.WriteJSONObject(ctx, w, api.NetworkTrafficEventsResponse{
		Data:         data,
		Page:         filter.Page,
		PageSize:     filter.PageSize,
		TotalRecords: int(total),
		TotalPages:   int((total + int64(filter.PageSize) - 1) / int64(filter.PageSize)),
	})
}

func parseFilter(q url.Values) (eventFilter, error) {
	f := eventFilter{
		ReporterID:     q.Get("reporter_id"),
		SourceID:       q.Get("source_id"),
		DestinationID:  q.Get("destination_id"),
		Type:           q.Get("type"),
		ConnectionType: q.Get("connection_type"),
		Direction:      q.Get("direction"),
		Search:         q.Get("search"),
		Page:           1,
		PageSize:       defaultPageSize,
	}

	var err error
	if v := q.Get("user_id"); v != "" {
		f.UserIDs = []string{v}
	}
	if f.Page, err = intParam(q, "page", 1, 1, maxPage); err != nil {
		return f, err
	}
	if f.PageSize, err = intParam(q, "page_size", defaultPageSize, 1, maxPageSize); err != nil {
		return f, err
	}
	if v := q.Get("protocol"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return f, err
		}
		f.Protocol = &p
	}
	if f.Start, err = timeParam(q, "start_date"); err != nil {
		return f, err
	}
	if f.End, err = timeParam(q, "end_date"); err != nil {
		return f, err
	}
	return f, nil
}

func intParam(q url.Values, name string, def, lo, hi int) (int, error) {
	v := q.Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, status.Errorf(status.InvalidArgument, "invalid %s: %s", name, v)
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
		return time.Time{}, status.Errorf(status.InvalidArgument, "invalid %s: %s", name, v)
	}
	return t, nil
}

func matchingUserIDs(users []*types.User, search string) []string {
	search = strings.ToLower(search)
	var ids []string
	for _, u := range users {
		if strings.Contains(strings.ToLower(u.Email), search) || strings.Contains(strings.ToLower(u.Name), search) {
			ids = append(ids, u.Id)
		}
	}
	return ids
}

func toAPIEvent(r *eventRecord, user *types.User) api.NetworkTrafficEvent {
	apiUser := api.NetworkTrafficUser{Id: r.UserID}
	if user != nil {
		apiUser.Email, apiUser.Name = user.Email, user.Name
	}
	events := make([]api.NetworkTrafficSubEvent, 0, len(r.SubEvents))
	for _, e := range r.SubEvents {
		events = append(events, api.NetworkTrafficSubEvent{Type: e.Type, Timestamp: e.Timestamp})
	}
	return api.NetworkTrafficEvent{
		FlowId:      r.FlowID,
		ReporterId:  r.ReporterID,
		Source:      toAPIEndpoint(r.Source),
		Destination: toAPIEndpoint(r.Destination),
		User:        apiUser,
		Policy:      api.NetworkTrafficPolicy{Id: r.PolicyID, Name: r.PolicyName},
		Icmp:        api.NetworkTrafficICMP{Type: r.ICMPType, Code: r.ICMPCode},
		Protocol:    r.Protocol,
		Direction:   r.Direction,
		RxBytes:     int(r.RxBytes),
		RxPackets:   int(r.RxPackets),
		TxBytes:     int(r.TxBytes),
		TxPackets:   int(r.TxPackets),
		NumOfStarts: int(r.NumOfStarts),
		NumOfEnds:   int(r.NumOfEnds),
		NumOfDrops:  int(r.NumOfDrops),
		WindowStart: r.WindowStart,
		WindowEnd:   r.WindowEnd,
		Events:      events,
	}
}

func toAPIEndpoint(e endpoint) api.NetworkTrafficEndpoint {
	return api.NetworkTrafficEndpoint{
		Id:          e.ID,
		Type:        e.Type,
		Name:        e.Name,
		Address:     e.Address,
		DnsLabel:    &e.DNSLabel,
		Os:          &e.OS,
		GeoLocation: api.NetworkTrafficLocation{CountryCode: e.CountryCode, CityName: e.CityName},
	}
}
