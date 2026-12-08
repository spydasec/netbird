package sshrecording

import (
	"context"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/groupsetting"
)

const settingCacheTTL = 2 * time.Second

type sentRequirement struct {
	accountID string
	required  bool
}

type cachedSetting struct {
	setting *groupsetting.Setting
	expires time.Time
}

type requirementTracker struct {
	mu       sync.Mutex
	peers    map[string]sentRequirement
	settings map[string]cachedSetting
	onStale  func(accountID, peerID string)
}

func (t *requirementTracker) sent(peerID, accountID string, required bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.peers == nil {
		t.peers = make(map[string]sentRequirement)
	}
	t.peers[peerID] = sentRequirement{accountID: accountID, required: required}
}

func (m *Module) OnStaleRequirement(fn func(accountID, peerID string)) {
	m.requirements.mu.Lock()
	defer m.requirements.mu.Unlock()
	m.requirements.onStale = fn
}

func (m *Module) CheckRequirement(peerID string, peerGroups []string) {
	t := &m.requirements
	t.mu.Lock()
	last, ok := t.peers[peerID]
	onStale := t.onStale
	t.mu.Unlock()
	if !ok || onStale == nil {
		return
	}

	s, err := m.cachedSetting(last.accountID)
	if err != nil {
		log.Debugf("SSH recording: check requirement of peer %s: %v", peerID, err)
		return
	}
	required := s.AllowsAny(peerGroups)
	if required == last.required {
		return
	}
	t.sent(peerID, last.accountID, required)
	go onStale(last.accountID, peerID)
}

func (m *Module) cachedSetting(accountID string) (*groupsetting.Setting, error) {
	t := &m.requirements
	now := time.Now()
	t.mu.Lock()
	c, ok := t.settings[accountID]
	t.mu.Unlock()
	if ok && now.Before(c.expires) {
		return c.setting, nil
	}

	s, err := m.Settings.Load(context.Background(), accountID)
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
