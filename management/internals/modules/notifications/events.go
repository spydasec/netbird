package notifications

import (
	"github.com/netbirdio/netbird/management/server/activity"
)

type EventType string

const (
	EventPeerPendingApproval   EventType = "peer.pending.approval"
	EventPeerAdd               EventType = "peer.add"
	EventRoutingPeerDisconnect EventType = "routing.peer.disconnect"
	EventRoutingPeerDelete     EventType = "routing.peer.delete"
	EventUserPendingApproval   EventType = "user.pending.approval"
	EventUserJoin              EventType = "user.join"
	EventServiceUserCreate     EventType = "service.user.create"
)

var eventDescriptions = map[EventType]string{
	EventPeerPendingApproval:   "Peer pending approval",
	EventPeerAdd:               "Peer added",
	EventRoutingPeerDisconnect: "Routing peer disconnected",
	EventRoutingPeerDelete:     "Routing peer deleted",
	EventUserPendingApproval:   "User pending approval",
	EventUserJoin:              "User joined",
	EventServiceUserCreate:     "Service user created",
}

var cloudOnlyEvents = []EventType{"idp.sync.token.expire", "edr.sync.token.expire"}

func (e EventType) valid() bool {
	_, ok := eventDescriptions[e]
	return ok
}

func (e EventType) Description() string {
	return eventDescriptions[e]
}

func eventTypesFor(ev *activity.Event) []EventType {
	switch ev.Activity {
	case activity.UserJoined:
		if metaFlag(ev.Meta, "pending_approval") {
			return []EventType{EventUserPendingApproval}
		}
		return []EventType{EventUserJoin}
	case activity.ServiceUserCreated:
		return []EventType{EventServiceUserCreate}
	case activity.PeerAddedByUser, activity.PeerAddedWithSetupKey:
		if metaFlag(ev.Meta, "pending_approval") {
			return []EventType{EventPeerAdd, EventPeerPendingApproval}
		}
		return []EventType{EventPeerAdd}
	case activity.PeerRemovedByUser:
		if metaFlag(ev.Meta, "routing_peer") {
			return []EventType{EventRoutingPeerDelete}
		}
	}
	return nil
}

func metaFlag(meta map[string]any, key string) bool {
	v, ok := meta[key].(bool)
	return ok && v
}
