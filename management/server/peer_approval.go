package server

import nbpeer "github.com/netbirdio/netbird/management/server/peer"

// applyPeerApproval approves a pending peer when the update clears approval_required.
func applyPeerApproval(peer, update *nbpeer.Peer) bool {
	if update.Status == nil || update.Status.RequiresApproval {
		return false
	}
	if peer.Status == nil || !peer.Status.RequiresApproval {
		return false
	}
	peer.Status.RequiresApproval = false
	return true
}
