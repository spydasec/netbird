package notifications

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"

	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/store"
)

const (
	queueSize    = 1000
	workers      = 4
	dedupeWindow = time.Minute
	channelRate  = rate.Limit(1)
	channelBurst = 30
)

var retryDelays = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute}

type notification struct {
	id        string
	eventType EventType
	accountID string
	timestamp time.Time
	initiator *person
	targetID  string
	target    *person
	meta      map[string]any
}

func (n *notification) details() [][2]string {
	var out [][2]string
	add := func(k string, v any) {
		if s := fmt.Sprint(v); v != nil && s != "" {
			out = append(out, [2]string{k, s})
		}
	}
	if name, ok := n.meta["name"]; ok {
		add("Peer", name)
		add("Address", n.meta["ip"])
		add("Domain", n.meta["fqdn"])
	}
	if n.target != nil {
		add("User", firstNonEmpty(n.target.Email, n.target.Name, n.target.ID))
	}
	if n.initiator != nil {
		add("By", firstNonEmpty(n.initiator.Email, n.initiator.Name, n.initiator.ID))
	}
	add("Setup key", n.meta["setup_key_name"])
	add("Last seen", n.meta["last_seen"])
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

type delivery struct {
	channel *Channel
	n       *notification
	attempt int
}

type dispatcher struct {
	channels *channelStore
	store    store.Store
	client   interface {
		deliver(ctx context.Context, d *delivery) error
	}

	queue chan *delivery

	mu       sync.Mutex
	seen     map[string]time.Time
	limiters map[string]*rate.Limiter

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (d *dispatcher) start(ctx context.Context) {
	d.ctx, d.cancel = context.WithCancel(ctx)
	for range workers {
		d.wg.Add(1)
		go d.work()
	}
}

func (d *dispatcher) stop() {
	if d.cancel == nil {
		return
	}
	d.cancel()
	d.wg.Wait()
}

func (d *dispatcher) work() {
	defer d.wg.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case job := <-d.queue:
			d.attempt(job)
		}
	}
}

func (d *dispatcher) notify(ev *activity.Event) {
	types := eventTypesFor(ev)
	if len(types) == 0 || d.ctx == nil || d.ctx.Err() != nil {
		return
	}
	go d.fanOut(ev, types, true)
}

func (d *dispatcher) notifyDirect(ev *activity.Event, t EventType) {
	if d.ctx == nil || d.ctx.Err() != nil {
		return
	}
	go d.fanOut(ev, []EventType{t}, false)
}

func (d *dispatcher) fanOut(ev *activity.Event, types []EventType, dedupe bool) {
	ctx := d.ctx
	channels, err := d.channels.list(ctx, ev.AccountID)
	if err != nil {
		log.Warnf("notifications: load channels of account %s: %v", ev.AccountID, err)
		return
	}
	for _, t := range types {
		if dedupe && d.duplicate(ev, t) {
			continue
		}
		var n *notification
		for _, c := range channels {
			if !c.subscribes(t) {
				continue
			}
			if n == nil {
				n = d.build(ctx, ev, t)
			}
			d.enqueue(&delivery{channel: c, n: n})
		}
	}
}

func (d *dispatcher) duplicate(ev *activity.Event, t EventType) bool {
	key := ev.AccountID + "|" + string(t) + "|" + ev.TargetID
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, at := range d.seen {
		if now.Sub(at) > dedupeWindow {
			delete(d.seen, k)
		}
	}
	if at, ok := d.seen[key]; ok && now.Sub(at) <= dedupeWindow {
		return true
	}
	d.seen[key] = now
	return false
}

func notificationID(ev *activity.Event, t EventType) string {
	if ev.ID == 0 {
		return xid.New().String() + "-" + string(t)
	}
	return strconv.FormatUint(ev.ID, 10) + "-" + string(t)
}

func (d *dispatcher) build(ctx context.Context, ev *activity.Event, t EventType) *notification {
	n := &notification{
		id:        notificationID(ev, t),
		eventType: t,
		accountID: ev.AccountID,
		timestamp: ev.Timestamp,
		targetID:  ev.TargetID,
		meta:      publicMeta(ev.Meta),
	}
	n.initiator = d.lookupUser(ctx, ev.InitiatorID)
	if ev.Activity == activity.UserJoined || ev.Activity == activity.ServiceUserCreated {
		n.target = d.lookupUser(ctx, ev.TargetID)
	}
	return n
}

var notifiedMeta = []string{
	"name", "fqdn", "ip", "ipv6", "os", "os_version", "hostname", "user_id",
	"setup_key_name", "pending_approval", "routing_peer", "last_seen",
}

func publicMeta(meta map[string]any) map[string]any {
	out := make(map[string]any)
	for _, k := range notifiedMeta {
		if v, ok := meta[k]; ok {
			out[k] = v
		}
	}
	return out
}

func (d *dispatcher) lookupUser(ctx context.Context, id string) *person {
	if id == "" || id == activity.SystemInitiator {
		return nil
	}
	p := &person{ID: id}
	if u, err := d.store.GetUserByUserID(ctx, store.LockingStrengthNone, id); err == nil {
		p.Name, p.Email = u.Name, u.Email
	}
	return p
}

func (d *dispatcher) enqueue(job *delivery) {
	select {
	case d.queue <- job:
	default:
		log.Warnf("notifications: queue full, dropping %s for channel %s", job.n.eventType, job.channel.ID)
	}
}

func (d *dispatcher) allow(channelID string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	l, ok := d.limiters[channelID]
	if !ok {
		l = rate.NewLimiter(channelRate, channelBurst)
		d.limiters[channelID] = l
	}
	return l.Allow()
}

func (d *dispatcher) attempt(job *delivery) {
	if job.attempt == 0 && !d.allow(job.channel.ID) {
		log.Warnf("notifications: channel %s is over its rate limit, dropping %s", job.channel.ID, job.n.eventType)
		return
	}
	err := d.client.deliver(d.ctx, job)
	if err == nil {
		return
	}
	var permanent permanentError
	if errors.As(err, &permanent) || job.attempt >= len(retryDelays) {
		log.Warnf("notifications: deliver %s to %s channel %s failed: %v", job.n.eventType, job.channel.Type, job.channel.ID, err)
		return
	}
	log.Debugf("notifications: deliver %s to channel %s failed, retrying: %v", job.n.eventType, job.channel.ID, err)
	delay := retryDelays[job.attempt]
	job.attempt++
	time.AfterFunc(delay, func() {
		if d.ctx.Err() == nil {
			d.enqueue(job)
		}
	})
}
