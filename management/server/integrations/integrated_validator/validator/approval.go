package validator

import (
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/networkmap/nmdata"
)

// needsApproval reports whether a peer being added must wait for an administrator.
func needsApproval(p *nbpeer.Peer, extraSettings *types.ExtraSettings, temporary bool) bool {
	return extraSettings != nil && extraSettings.PeerApprovalEnabled && !temporary && !p.ProxyMeta.Embedded
}

func markPendingApproval(p *nbpeer.Peer, extraSettings *types.ExtraSettings, temporary bool) *nbpeer.Peer {
	prepared := p.Copy()
	if !needsApproval(prepared, extraSettings, temporary) {
		return prepared
	}
	if prepared.Status == nil {
		prepared.Status = &nbpeer.PeerStatus{}
	}
	prepared.Status.RequiresApproval = true
	return prepared
}

func isPendingApproval(p *nbpeer.Peer) bool {
	return p.Status != nil && p.Status.RequiresApproval
}

func approvedPeers(peers []*nmdata.Peer) map[string]struct{} {
	approved := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		if p.RequiresApproval {
			continue
		}
		approved[p.ID] = struct{}{}
	}
	return approved
}
