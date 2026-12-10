package sshrecording

// OnStaleRequirement sets the function that pushes a fresh config to a peer whose
// groups changed whether it must record.
func (m *Module) OnStaleRequirement(fn func(accountID, peerID string)) {
	m.Settings.OnStaleDecision(fn)
}

// CheckRequirement reports the peer when its groups changed whether it must record.
func (m *Module) CheckRequirement(peerID string, peerGroups []string) {
	m.Settings.CheckDecision(peerID, peerGroups)
}
