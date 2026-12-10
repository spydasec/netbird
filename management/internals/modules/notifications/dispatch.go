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
	if n.eventType == EventServiceUserCreate {
		name, _ := n.meta["name"].(string)
		add("Service user", firstNonEmpty(name, n.targetID))
	} else if name, ok := n.meta["name"]; ok {
		add("Peer", name)
		add("Address", n.meta["ip"])
		add("Domain", n.meta["fqdn"])
	}
	if n.target != nil && n.eventType != EventServiceUserCreate {
		add("User", firstNonEmpty(n.target.Email, n.target.Name, n.target.ID))
	}
	if n.initiator != nil {
		add("By", firstNonEmpty(n.initiator.Email, n.initiator.Name, n.initiator.ID))
	}
	add("Setup key", n.meta["setup_key_name"])
	add("Last seen", readableTime(n.meta["last_seen"]))
	return out
}

func readableTime(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return v
	}
	return t.UTC().Format(time.RFC1123)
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
	channel  *Channel
	n        *notification
	attempt  int
	admitted bool
}

type dispatcher struct {
	channels *channelStore
	store    store.Store
	client   interface {
		deliver(ctx context.Context, d *delivery) error
	}

	queue chan *delivery

	mu         sync.Mutex
	seen       map[string]time.Time
	lastPrune  time.Time
	limiters   map[string]*rate.Limiter
	gates      map[string]*channelGate
	emailLimit *rate.Limiter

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
	if now.Sub(d.lastPrune) > dedupeWindow {
		for k, at := range d.seen {
			if now.Sub(at) > dedupeWindow {
				delete(d.seen, k)
			}
		}
		d.lastPrune = now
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
	if ev.Activity != activity.PeerAddedWithSetupKey {
		n.initiator = d.lookupUser(ctx, ev.InitiatorID)
	}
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

type channelGate struct {
	busy        bool
	pausedUntil time.Time
	waiting     []*delivery
}

const maxWaiting = 100

var failurePause = 30 * time.Second

const emailsPerMinute = 60

func (d *dispatcher) forget(channelID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.limiters, channelID)
	delete(d.gates, channelID)
}

func (d *dispatcher) enter(job *delivery) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	g, ok := d.gates[job.channel.ID]
	if !ok {
		g = &channelGate{}
		d.gates[job.channel.ID] = g
	}
	if wait := time.Until(g.pausedUntil); wait > 0 {
		d.later(wait, job)
		return false
	}
	if g.busy {
		if len(g.waiting) >= maxWaiting {
			log.Warnf("notifications: channel %s has too many waiting deliveries, dropping %s", job.channel.ID, job.n.eventType)
			return false
		}
		g.waiting = append(g.waiting, job)
		return false
	}
	g.busy = true
	return true
}

func (d *dispatcher) leave(channelID string, failed bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	g, ok := d.gates[channelID]
	if !ok {
		return
	}
	g.busy = false
	delay := time.Duration(0)
	if failed {
		g.pausedUntil = time.Now().Add(failurePause)
		delay = failurePause
	}
	if len(g.waiting) == 0 {
		return
	}
	next := g.waiting[0]
	g.waiting = g.waiting[1:]
	d.later(delay, next)
}

func (d *dispatcher) later(delay time.Duration, job *delivery) {
	time.AfterFunc(delay, func() {
		if d.ctx.Err() == nil {
			d.enqueue(job)
		}
	})
}

func (d *dispatcher) attempt(job *delivery) {
	if !job.admitted {
		if !d.allow(job.channel.ID) {
			log.Warnf("notifications: channel %s is over its rate limit, dropping %s", job.channel.ID, job.n.eventType)
			return
		}
		job.admitted = true
	}
	if job.attempt > 0 && !d.refresh(job) {
		return
	}
	if !d.enter(job) {
		return
	}
	if job.channel.Type == ChannelEmail && d.emailLimit != nil && !d.emailLimit.Allow() {
		d.leave(job.channel.ID, false)
		log.Warnf("notifications: server email limit reached, dropping %s for channel %s", job.n.eventType, job.channel.ID)
		return
	}

	err := d.client.deliver(d.ctx, job)
	var permanent permanentError
	isPermanent := errors.As(err, &permanent)
	d.leave(job.channel.ID, err != nil && !isPermanent)
	if err == nil {
		return
	}
	if isPermanent || job.attempt >= len(retryDelays) {
		log.Warnf("notifications: deliver %s to %s channel %s failed: %v", job.n.eventType, job.channel.Type, job.channel.ID, err)
		return
	}
	log.Debugf("notifications: deliver %s to channel %s failed, retrying: %v", job.n.eventType, job.channel.ID, err)
	delay := retryDelays[job.attempt]
	job.attempt++
	d.later(delay, job)
}

func (d *dispatcher) refresh(job *delivery) bool {
	c, err := d.channels.get(d.ctx, job.channel.AccountID, job.channel.ID)
	if err != nil || !c.subscribes(job.n.eventType) {
		log.Debugf("notifications: dropping retry of %s: channel %s changed or was removed", job.n.eventType, job.channel.ID)
		return false
	}
	job.channel = c
	return true
}
