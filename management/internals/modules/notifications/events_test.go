package notifications

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netbirdio/netbird/management/server/activity"
)

func TestEventTypesFor(t *testing.T) {
	for name, tc := range map[string]struct {
		ev   activity.Event
		want []EventType
	}{
		"user joined":         {activity.Event{Activity: activity.UserJoined}, []EventType{EventUserJoin}},
		"user pending":        {activity.Event{Activity: activity.UserJoined, Meta: map[string]any{"pending_approval": true}}, []EventType{EventUserPendingApproval}},
		"service user":        {activity.Event{Activity: activity.ServiceUserCreated}, []EventType{EventServiceUserCreate}},
		"peer added":          {activity.Event{Activity: activity.PeerAddedByUser}, []EventType{EventPeerAdd}},
		"peer pending":        {activity.Event{Activity: activity.PeerAddedWithSetupKey, Meta: map[string]any{"pending_approval": true}}, []EventType{EventPeerAdd, EventPeerPendingApproval}},
		"routing peer delete": {activity.Event{Activity: activity.PeerRemovedByUser, Meta: map[string]any{"routing_peer": true}}, []EventType{EventRoutingPeerDelete}},
		"plain peer delete":   {activity.Event{Activity: activity.PeerRemovedByUser}, nil},
		"unrelated":           {activity.Event{Activity: activity.NotificationChannelCreated}, nil},
		"flag not a bool":     {activity.Event{Activity: activity.PeerRemovedByUser, Meta: map[string]any{"routing_peer": "true"}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, eventTypesFor(&tc.ev))
		})
	}
}
