package server

import (
	"context"
	"slices"

	log "github.com/sirupsen/logrus"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
)

func peerRemovedMeta(ctx context.Context, transaction store.Store, accountID string, peer *nbpeer.Peer, dnsDomain string) map[string]any {
	meta := peer.EventMeta(dnsDomain)
	if isRoutingPeer(ctx, transaction, accountID, peer.ID) {
		meta["routing_peer"] = true
	}
	return meta
}

func isRoutingPeer(ctx context.Context, transaction store.Store, accountID, peerID string) bool {
	groups, err := transaction.GetPeerGroupIDs(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		log.WithContext(ctx).Debugf("routing peer check: load groups of peer %s: %v", peerID, err)
	}
	usesPeer := func(peer string, peerGroups []string) bool {
		return peer == peerID || slices.ContainsFunc(peerGroups, func(g string) bool { return slices.Contains(groups, g) })
	}

	routes, err := transaction.GetAccountRoutes(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		log.WithContext(ctx).Debugf("routing peer check: load routes: %v", err)
	}
	for _, r := range routes {
		if usesPeer(r.Peer, r.PeerGroups) {
			return true
		}
	}

	routers, err := transaction.GetNetworkRoutersByAccountID(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		log.WithContext(ctx).Debugf("routing peer check: load network routers: %v", err)
	}
	for _, r := range routers {
		if usesPeer(r.Peer, r.PeerGroups) {
			return true
		}
	}
	return false
}
