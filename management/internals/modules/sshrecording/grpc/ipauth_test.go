package grpc

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"google.golang.org/grpc/peer"
)

const testAccountID = "test-account"

type IdentityResolver interface {
	IdentityForIP(ip netip.Addr) (pubKey, fqdn string, ok bool)
}

type IPAuthenticator struct {
	Resolver IdentityResolver
}

func (a IPAuthenticator) Authenticate(ctx context.Context, claimedPeerID string) (Identity, error) {
	if claimedPeerID == "" {
		return Identity{}, fmt.Errorf("claimed_peer_id is empty")
	}

	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return Identity{}, fmt.Errorf("no peer address in stream context")
	}
	tcpAddr, ok := p.Addr.(*net.TCPAddr)
	if !ok {
		return Identity{}, fmt.Errorf("unexpected peer address type %T", p.Addr)
	}
	ip, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok {
		return Identity{}, fmt.Errorf("invalid peer IP %v", tcpAddr.IP)
	}
	ip = ip.Unmap()

	resolvedPeerID, fqdn, ok := a.Resolver.IdentityForIP(ip)
	if !ok {
		return Identity{}, fmt.Errorf("no known peer identity for tunnel source %s", ip)
	}
	if resolvedPeerID != claimedPeerID {
		return Identity{}, fmt.Errorf("claimed peer id %q does not match resolved identity %q for %s", claimedPeerID, resolvedPeerID, ip)
	}
	return Identity{AccountID: testAccountID, PeerID: resolvedPeerID, IP: ip.String(), Name: fqdn}, nil
}

func (a IPAuthenticator) ResolveSource(_ context.Context, _ string, ip netip.Addr) (Source, bool) {
	pubKey, fqdn, ok := a.Resolver.IdentityForIP(ip)
	if !ok {
		return Source{}, false
	}
	return Source{PeerID: pubKey, Name: fqdn}, true
}

func (s *Service) slotCount(key string) int {
	s.slotsMu.Lock()
	defer s.slotsMu.Unlock()
	return s.slots[key]
}
