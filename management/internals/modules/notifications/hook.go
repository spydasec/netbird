package notifications

import (
	"context"
	"sync/atomic"

	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/server/activity"
)

type HookedStore struct {
	activity.Store
	sink atomic.Pointer[func(*activity.Event)]
}

func NewHookedStore(inner activity.Store) *HookedStore {
	return &HookedStore{Store: inner}
}

func (h *HookedStore) SetSink(fn func(*activity.Event)) {
	h.sink.Store(&fn)
}

func (h *HookedStore) Save(ctx context.Context, event *activity.Event) (*activity.Event, error) {
	saved, err := h.Store.Save(ctx, event)
	if err != nil {
		return saved, err
	}
	if fn := h.sink.Load(); fn != nil {
		ev := event.Copy()
		if saved != nil {
			ev.ID = saved.ID
		}
		(*fn)(ev)
	}
	return saved, nil
}

func (h *HookedStore) DB() *gorm.DB {
	if withDB, ok := h.Store.(interface{ DB() *gorm.DB }); ok {
		return withDB.DB()
	}
	return nil
}
