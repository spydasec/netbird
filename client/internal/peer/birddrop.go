package peer

import "sync"

type birdDropDecision struct {
	mu       sync.Mutex
	set      bool
	allowed  bool
	onChange []func()
}

func (d *Status) SetBirdDropAllowed(allowed bool) {
	if d == nil {
		return
	}
	d.birdDrop.update(true, allowed)
}

func (d *Status) ResetBirdDropAllowed() {
	if d == nil {
		return
	}
	d.birdDrop.update(false, false)
}

func (d *Status) BirdDropAllowedByManagement() bool {
	if d == nil {
		return true
	}
	d.birdDrop.mu.Lock()
	defer d.birdDrop.mu.Unlock()
	return !d.birdDrop.set || d.birdDrop.allowed
}

func (d *Status) OnBirdDropDecisionChange(fn func()) {
	if d == nil {
		return
	}
	d.birdDrop.mu.Lock()
	defer d.birdDrop.mu.Unlock()
	d.birdDrop.onChange = append(d.birdDrop.onChange, fn)
}

func (b *birdDropDecision) update(set, allowed bool) {
	b.mu.Lock()
	before := !b.set || b.allowed
	b.set, b.allowed = set, allowed
	after := !b.set || b.allowed
	listeners := append([]func(){}, b.onChange...)
	b.mu.Unlock()

	if before == after {
		return
	}
	for _, fn := range listeners {
		go fn()
	}
}
