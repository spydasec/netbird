package server

import (
	"context"
	"slices"

	log "github.com/sirupsen/logrus"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
)

// peerRemovedMeta is the delete event's meta, marking a peer that routed traffic.
func peerRemovedMeta(peer *nbpeer.Peer, dnsDomain string, isRouting func(string) bool) map[string]any {
	meta := peer.EventMeta(dnsDomain)
	if isRouting(peer.ID) {
		meta["routing_peer"] = true
	}
	return meta
}

func routingPeerChecker(ctx context.Context, transaction store.Store, accountID string) func(peerID string) bool {
	var (
		loaded  bool
		direct  []string
		viaGrps []string
		members map[string][]string
	)
	load := func() {
		loaded = true
		routes, err := transaction.GetAccountRoutes(ctx, store.LockingStrengthNone, accountID)
		if err != nil {
			log.WithContext(ctx).Debugf("routing peer check: load routes: %v", err)
		}
		for _, r := range routes {
			if r.Enabled {
				direct, viaGrps = append(direct, r.Peer), append(viaGrps, r.PeerGroups...)
			}
		}
		routers, err := transaction.GetNetworkRoutersByAccountID(ctx, store.LockingStrengthNone, accountID)
		if err != nil {
			log.WithContext(ctx).Debugf("routing peer check: load network routers: %v", err)
		}
		for _, r := range routers {
			if r.Enabled {
				direct, viaGrps = append(direct, r.Peer), append(viaGrps, r.PeerGroups...)
			}
		}
		if len(viaGrps) == 0 {
			return
		}
		groups, err := transaction.GetAccountGroups(ctx, store.LockingStrengthNone, accountID)
		if err != nil {
			log.WithContext(ctx).Debugf("routing peer check: load groups: %v", err)
		}
		members = make(map[string][]string, len(groups))
		for _, g := range groups {
			members[g.ID] = g.Peers
		}
	}
	return func(peerID string) bool {
		if !loaded {
			load()
		}
		if slices.Contains(direct, peerID) {
			return true
		}
		for _, g := range viaGrps {
			if slices.Contains(members[g], peerID) {
				return true
			}
		}
		return false
	}
}
