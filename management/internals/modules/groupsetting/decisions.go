package groupsetting

import (
	"context"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const settingCacheTTL = 2 * time.Second

type sentDecision struct {
	accountID string
	allowed   bool
}

type cachedSetting struct {
	setting *Setting
	expires time.Time
}

// decisionTracker remembers what each peer was last told, so a peer whose groups
// change the decision is pushed a fresh config instead of waiting for its next refresh.
type decisionTracker struct {
	mu       sync.Mutex
	peers    map[string]sentDecision
	settings map[string]cachedSetting
	onStale  func(accountID, peerID string)
}

// Sent records the decision a peer was just sent.
func (m *Manager) Sent(peerID, accountID string, allowed bool) {
	t := &m.decisions
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.peers == nil {
		t.peers = make(map[string]sentDecision)
	}
	t.peers[peerID] = sentDecision{accountID: accountID, allowed: allowed}
}

// OnStaleDecision sets the function called for a peer whose decision changed.
func (m *Manager) OnStaleDecision(fn func(accountID, peerID string)) {
	m.decisions.mu.Lock()
	defer m.decisions.mu.Unlock()
	m.decisions.onStale = fn
}

// CheckDecision compares a peer's current groups with the decision it was last sent
// and reports the peer when they no longer agree. Peers never sent one are skipped.
func (m *Manager) CheckDecision(peerID string, peerGroups []string) {
	t := &m.decisions
	t.mu.Lock()
	last, ok := t.peers[peerID]
	onStale := t.onStale
	t.mu.Unlock()
	if !ok || onStale == nil {
		return
	}

	s, err := m.cachedSetting(last.accountID)
	if err != nil {
		log.Debugf("%s: check decision of peer %s: %v", m.opts.Name, peerID, err)
		return
	}
	allowed := s.AllowsAny(peerGroups)
	if allowed == last.allowed {
		return
	}
	m.Sent(peerID, last.accountID, allowed)
	go onStale(last.accountID, peerID)
}

func (m *Manager) cachedSetting(accountID string) (*Setting, error) {
	t := &m.decisions
	now := time.Now()
	t.mu.Lock()
	c, ok := t.settings[accountID]
	t.mu.Unlock()
	if ok && now.Before(c.expires) {
		return c.setting, nil
	}

	s, err := m.Load(context.Background(), accountID)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.settings == nil {
		t.settings = make(map[string]cachedSetting)
	}
	for id, c := range t.settings {
		if now.After(c.expires) {
			delete(t.settings, id)
		}
	}
	t.settings[accountID] = cachedSetting{setting: s, expires: now.Add(settingCacheTTL)}
	return s, nil
}
