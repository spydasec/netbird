package trafficevents

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	flowproto "github.com/netbirdio/netbird/flow/proto"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

const (
	snapshotTTL     = 30 * time.Second
	snapshotMinAge  = 3 * time.Second
	staleSnapshotGC = 10 * snapshotTTL
	maxEventSize    = 2048
	maxIDLength     = 64
	maxClockPast    = 24 * time.Hour
	maxClockFuture  = 5 * time.Minute
)

var errMalformedEvent = errors.New("malformed traffic event")

var resourceEndpointTypes = map[resourceTypes.NetworkResourceType]string{
	resourceTypes.Host:   "HOST_RESOURCE",
	resourceTypes.Subnet: "SUBNET_RESOURCE",
	resourceTypes.Domain: "DOMAIN_RESOURCE",
}

type accountSnapshot struct {
	loadedAt     time.Time
	peersByIP    map[netip.Addr]*nbpeer.Peer
	peersByID    map[string]*nbpeer.Peer
	routingPeers map[string]struct{}
	policyNames  map[string]string
	resources    map[string]*resourceTypes.NetworkResource
	routeNames   map[string]string
	overlay      []netip.Prefix
}

type enricher struct {
	store store.Store
	now   func() time.Time

	mu        sync.Mutex
	snapshots map[string]*accountSnapshot
}

func newEnricher(st store.Store) *enricher {
	return &enricher{store: st, now: time.Now, snapshots: make(map[string]*accountSnapshot)}
}

func (e *enricher) snapshot(ctx context.Context, accountID string) (*accountSnapshot, error) {
	e.mu.Lock()
	snap, ok := e.snapshots[accountID]
	e.mu.Unlock()
	if ok && time.Since(snap.loadedAt) < snapshotTTL {
		return snap, nil
	}

	snap, err := e.load(ctx, accountID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	for id, s := range e.snapshots {
		if time.Since(s.loadedAt) > staleSnapshotGC {
			delete(e.snapshots, id)
		}
	}
	e.snapshots[accountID] = snap
	e.mu.Unlock()
	return snap, nil
}

func (e *enricher) refresh(ctx context.Context, accountID string, stale *accountSnapshot) (*accountSnapshot, error) {
	e.mu.Lock()
	current := e.snapshots[accountID]
	e.mu.Unlock()
	if current != nil && current != stale {
		return current, nil
	}
	if time.Since(stale.loadedAt) < snapshotMinAge {
		return stale, nil
	}
	snap, err := e.load(ctx, accountID)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.snapshots[accountID] = snap
	e.mu.Unlock()
	return snap, nil
}

func (s *accountSnapshot) missesPeer(reporterID string, rec *eventRecord) bool {
	if _, ok := s.peersByID[reporterID]; !ok {
		return true
	}
	if rec == nil {
		return false
	}
	return s.unknownOverlay(rec.Source) || s.unknownOverlay(rec.Destination)
}

func (s *accountSnapshot) unknownOverlay(ep endpoint) bool {
	if ep.Type != "UNKNOWN" {
		return false
	}
	ap, err := netip.ParseAddrPort(ep.Address)
	if err != nil {
		return false
	}
	for _, p := range s.overlay {
		if p.Contains(ap.Addr()) {
			return true
		}
	}
	return false
}

func overlayPrefixes(n *types.Network) []netip.Prefix {
	var out []netip.Prefix
	for _, ipNet := range []net.IPNet{n.Net, n.NetV6} {
		ones, _ := ipNet.Mask.Size()
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok || ipNet.Mask == nil {
			continue
		}
		out = append(out, netip.PrefixFrom(addr.Unmap(), ones).Masked())
	}
	return out
}

func (e *enricher) load(ctx context.Context, accountID string) (*accountSnapshot, error) {
	peers, err := e.store.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "", "")
	if err != nil {
		return nil, fmt.Errorf("load peers: %w", err)
	}
	policies, err := e.store.GetAccountPolicies(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, fmt.Errorf("load policies: %w", err)
	}
	resources, err := e.store.GetNetworkResourcesByAccountID(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, fmt.Errorf("load network resources: %w", err)
	}
	routes, err := e.store.GetAccountRoutes(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, fmt.Errorf("load routes: %w", err)
	}
	routers, err := e.store.GetNetworkRoutersByAccountID(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, fmt.Errorf("load network routers: %w", err)
	}
	groups, err := e.store.GetAccountGroups(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, fmt.Errorf("load groups: %w", err)
	}
	network, err := e.store.GetAccountNetwork(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, fmt.Errorf("load network: %w", err)
	}

	snap := &accountSnapshot{
		loadedAt:     time.Now(),
		peersByIP:    make(map[netip.Addr]*nbpeer.Peer, len(peers)),
		peersByID:    make(map[string]*nbpeer.Peer, len(peers)),
		routingPeers: make(map[string]struct{}),
		policyNames:  make(map[string]string, len(policies)),
		resources:    make(map[string]*resourceTypes.NetworkResource, len(resources)),
		routeNames:   make(map[string]string, len(routes)),
		overlay:      overlayPrefixes(network),
	}
	for _, p := range peers {
		snap.peersByID[p.ID] = p
		if p.IP.IsValid() {
			snap.peersByIP[p.IP.Unmap()] = p
		}
		if p.IPv6.IsValid() {
			snap.peersByIP[p.IPv6] = p
		}
	}
	for _, p := range policies {
		snap.policyNames[p.ID] = p.Name
	}
	for _, r := range resources {
		snap.resources[r.ID] = r
	}

	groupPeers := make(map[string][]string, len(groups))
	for _, g := range groups {
		groupPeers[g.ID] = g.Peers
	}
	addRouting := func(peerID string, peerGroups []string) {
		if peerID != "" {
			snap.routingPeers[peerID] = struct{}{}
		}
		for _, g := range peerGroups {
			for _, id := range groupPeers[g] {
				snap.routingPeers[id] = struct{}{}
			}
		}
	}
	for _, r := range routes {
		snap.routeNames[string(r.ID)] = string(r.NetID)
		addRouting(r.Peer, r.PeerGroups)
	}
	for _, r := range routers {
		addRouting(r.Peer, r.PeerGroups)
	}
	return snap, nil
}

func validateEvent(ev *flowproto.FlowEvent) error {
	f := ev.GetFlowFields()
	switch {
	case f == nil:
		return fmt.Errorf("%w: no flow fields", errMalformedEvent)
	case proto.Size(ev) > maxEventSize:
		return fmt.Errorf("%w: event too large", errMalformedEvent)
	case len(ev.GetEventId()) != 16 || len(f.GetFlowId()) != 16:
		return fmt.Errorf("%w: event and flow IDs must be UUIDs", errMalformedEvent)
	case !isID(f.GetRuleId()) || !isID(f.GetSourceResourceId()) || !isID(f.GetDestResourceId()):
		return fmt.Errorf("%w: invalid rule or resource ID", errMalformedEvent)
	}
	for _, n := range []uint64{f.GetRxBytes(), f.GetRxPackets(), f.GetTxBytes(), f.GetTxPackets(),
		f.GetNumOfStarts(), f.GetNumOfEnds(), f.GetNumOfDrops()} {
		if n > math.MaxInt64 {
			return fmt.Errorf("%w: counter out of range", errMalformedEvent)
		}
	}
	return nil
}

func isID(b []byte) bool {
	if len(b) > maxIDLength {
		return false
	}
	for _, c := range b {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func (e *enricher) clampTime(t time.Time) time.Time {
	now := e.now().UTC()
	if t.Before(now.Add(-maxClockPast)) || t.After(now.Add(maxClockFuture)) {
		return now
	}
	return t.UTC()
}

func (e *enricher) record(s *accountSnapshot, reporter *nbpeer.Peer, ev *flowproto.FlowEvent) (*eventRecord, error) {
	if err := validateEvent(ev); err != nil {
		return nil, err
	}
	f := ev.GetFlowFields()

	srcPort, dstPort := uint16(f.GetPortInfo().GetSourcePort()), uint16(f.GetPortInfo().GetDestPort())
	src, srcPeer := s.endpoint(f.GetSourceIp(), srcPort, string(f.GetSourceResourceId()))
	dst, dstPeer := s.endpoint(f.GetDestIp(), dstPort, string(f.GetDestResourceId()))

	// A peer only sees flows it is an end of, or forwards as a routing peer; anything
	// else it reports is fabricated.
	reporterIsEnd := srcPeer == reporter.ID || dstPeer == reporter.ID
	if _, routing := s.routingPeers[reporter.ID]; !reporterIsEnd && !routing {
		return nil, fmt.Errorf("%w: reporter is not part of the flow", errMalformedEvent)
	}

	ts := e.clampTime(ev.GetTimestamp().AsTime())
	rec := &eventRecord{
		AccountID:   reporter.AccountID,
		ReporterID:  reporter.ID,
		FlowID:      uuid.UUID(f.GetFlowId()).String(),
		Timestamp:   ts,
		Protocol:    int(f.GetProtocol()),
		Direction:   f.GetDirection().String(),
		ICMPType:    int(f.GetIcmpInfo().GetIcmpType()),
		ICMPCode:    int(f.GetIcmpInfo().GetIcmpCode()),
		PolicyID:    string(f.GetRuleId()),
		Source:      src,
		Destination: dst,
		RxBytes:     f.GetRxBytes(),
		RxPackets:   f.GetRxPackets(),
		TxBytes:     f.GetTxBytes(),
		TxPackets:   f.GetTxPackets(),
		NumOfStarts: f.GetNumOfStarts(),
		NumOfEnds:   f.GetNumOfEnds(),
		NumOfDrops:  f.GetNumOfDrops(),
	}
	rec.Aggregated = rec.NumOfStarts+rec.NumOfEnds+rec.NumOfDrops > 0
	rec.HasStart = f.GetType() == flowproto.Type_TYPE_START || rec.NumOfStarts > 0
	rec.HasEnd = f.GetType() == flowproto.Type_TYPE_END || rec.NumOfEnds > 0
	rec.HasDrop = f.GetType() == flowproto.Type_TYPE_DROP || rec.NumOfDrops > 0
	rec.SubEvents = subEventsFor(rec, f.GetType(), ts)

	if ev.GetWindowStart() != nil {
		rec.WindowStart = e.clampTime(ev.GetWindowStart().AsTime())
	}
	if ev.GetWindowEnd() != nil {
		rec.WindowEnd = e.clampTime(ev.GetWindowEnd().AsTime())
	}
	rec.PolicyName = s.policyNames[rec.PolicyID]
	rec.ConnectionType = connectionType(src, dst)
	if p, ok := s.peersByID[srcPeer]; ok {
		rec.UserID = p.UserID
	}
	return rec, nil
}

func subEventsFor(rec *eventRecord, typ flowproto.Type, ts time.Time) []subEvent {
	var events []subEvent
	for _, k := range []struct {
		has bool
		t   flowproto.Type
	}{{rec.HasStart, flowproto.Type_TYPE_START}, {rec.HasEnd, flowproto.Type_TYPE_END}, {rec.HasDrop, flowproto.Type_TYPE_DROP}} {
		if k.has {
			events = append(events, subEvent{Type: k.t.String(), Timestamp: ts})
		}
	}
	if len(events) == 0 {
		events = append(events, subEvent{Type: typ.String(), Timestamp: ts})
	}
	return events
}

func connectionType(src, dst endpoint) string {
	if src.Type == "PEER" && dst.Type == "PEER" {
		return "P2P"
	}
	return "ROUTED"
}

func (s *accountSnapshot) endpoint(rawIP []byte, port uint16, resourceID string) (endpoint, string) {
	addr, ok := netip.AddrFromSlice(rawIP)
	if !ok {
		return endpoint{Type: "UNKNOWN"}, ""
	}
	addr = addr.Unmap()
	ep := endpoint{Type: "UNKNOWN", Address: netip.AddrPortFrom(addr, port).String()}

	if resourceID != "" {
		if r, ok := s.resources[resourceID]; ok {
			ep.ID, ep.Name, ep.Type = r.ID, r.Name, resourceEndpointTypes[r.Type]
			return ep, ""
		}
		if name, ok := s.routeNames[resourceID]; ok {
			ep.ID, ep.Name, ep.Type = resourceID, name, "ROUTE"
			return ep, ""
		}
	}

	p, ok := s.peersByIP[addr]
	if !ok {
		return ep, ""
	}
	ep.ID, ep.Name, ep.Type = p.ID, p.Name, "PEER"
	ep.DNSLabel = p.DNSLabel
	ep.OS = p.Meta.OS
	ep.CountryCode = p.Location.CountryCode
	ep.CityName = p.Location.CityName
	return ep, p.ID
}
