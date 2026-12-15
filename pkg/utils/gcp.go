// Copyright 2025 The Kube-burner Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package utils

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/proto"
)

// GCPCloudRouterProvider implements BCCRouteServerProvider for GCP Cloud Router.
// On GCP the cluster nodes are Network Connectivity Center router appliances that peer with a Cloud Router,
// usually with two BGP sessions per node (one per Cloud Router interface), both with the node IP as peer IP.
//
//   - T1/T1.5: the routes the Cloud Router learned from each BGP session (routers.listBgpRoutes), stamped
//     per session as on Azure. Sessions are re-listed only when their learned route count
//     (routers.getRouterStatus bgpPeerStatus) changes, plus a periodic full re-list.
//   - T2: GCP exposes no Cloud Router FIB state, so ReportsFIB is false and T2 is recorded with T3.
//   - T3/T3.5: the dynamic routes the Cloud Router programmed into its VPC (routers.getRouterStatus
//     bestRoutes), per next hop: T3 when the route is programmed via the first node, T3.5 via every node.
//     bestRoutes only lists the best (ECMP) paths, so T3.5 assumes all nodes advertise with equal MED,
//     as OVN-Kubernetes does.
//
// T1.5 and T3.5 count only the sessions (and their nodes) that getRouterStatus currently reports UP, so a session
// that is down or removed, e.g. by a BGP peer removal test, does not block them.
//
// Credentials come from Application Default Credentials (GOOGLE_APPLICATION_CREDENTIALS or gcloud auth).
// Only IPv4 routes are queried, since listBgpRoutes requires an address family.
type GCPCloudRouterProvider struct {
	client     *compute.RoutersClient
	limiter    *rate.Limiter // keeps per-session polling within the Compute API read quota
	projectID  string
	region     string // Cloud Router is a regional resource
	routerName string

	// Discovered once at startup from the Cloud Router
	network        string            // VPC network the Cloud Router belongs to
	networkProject string            // project of the VPC network (the host project with Shared VPC)
	routingMode    string            // VPC dynamic routing mode (REGIONAL or GLOBAL); empty if it could not be read
	peers          []string          // router appliance BGP session names
	peerNextHops   []string          // distinct router appliance IPs, the next hops of the dynamic routes they advertise
	sessionNextHop map[string]string // BGP session -> its router appliance IP

	fullRelistEvery time.Duration // every session is re-listed at least this often, whether or not its count changed

	mu             sync.Mutex
	upSessions     map[string]bool            // sessions UP in the latest getRouterStatus; T1.5/T3.5 count only these
	noneUp         bool                       // the latest getRouterStatus reported no session UP, so upSessions holds all
	ribSeen        sightings                  // prefix -> BGP session -> when its learned routes first contained the prefix
	tableSeen      sightings                  // subnet -> next hop -> when the VPC dynamic routes first contained it via that next hop
	routerBestSeen map[string]time.Time       // subnet -> when bestRoutesForRouter first contained it; only logged against T3
	learned        map[string]map[string]bool // BGP session -> prefixes at its last listing
	learnedCount   map[string]uint32          // BGP session -> its numLearnedRoutes when it was last listed
	lastFullList   time.Time                  // start of the last round that listed every session
}

// gcpFullRelistInterval bounds how late T1/T1.5 can be when a session's learned route count misses a change
// (an addition and a withdrawal in the same poll).
const gcpFullRelistInterval = 10 * time.Second

// NewGCPCloudRouterProvider creates a new GCP Cloud Router provider and discovers its router appliance BGP peers.
// apiQPS caps the Compute API requests per second the provider sends.
func NewGCPCloudRouterProvider(projectID, region, routerName string, apiQPS float64) (*GCPCloudRouterProvider, error) {
	return newGCPCloudRouterProvider(projectID, region, routerName, apiQPS)
}

// newGCPCloudRouterProvider is NewGCPCloudRouterProvider with client options, so tests can use a fake endpoint.
func newGCPCloudRouterProvider(projectID, region, routerName string, apiQPS float64, opts ...option.ClientOption) (*GCPCloudRouterProvider, error) {
	if projectID == "" || region == "" || routerName == "" {
		return nil, fmt.Errorf("GCP project, region and Cloud Router name are required")
	}
	if apiQPS <= 0 {
		return nil, fmt.Errorf("GCP API QPS must be positive, got %v", apiQPS)
	}

	ctx := context.Background()
	client, err := compute.NewRoutersRESTClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("unable to create GCP Cloud Router client: %w", err)
	}

	p := &GCPCloudRouterProvider{
		client:          client,
		limiter:         rate.NewLimiter(rate.Limit(apiQPS), 1),
		projectID:       projectID,
		region:          region,
		routerName:      routerName,
		fullRelistEvery: gcpFullRelistInterval,
		ribSeen:         sightings{},
		tableSeen:       sightings{},
		routerBestSeen:  map[string]time.Time{},
		learned:         map[string]map[string]bool{},
		learnedCount:    map[string]uint32{},
		sessionNextHop:  map[string]string{},
		upSessions:      map[string]bool{},
	}
	if err := p.discoverPeers(ctx); err != nil {
		client.Close()
		return nil, err
	}
	// Until the first getRouterStatus, every configured session counts
	for _, peer := range p.peers {
		p.upSessions[peer] = true
	}
	log.Infof("Using %d BGP sessions to %d router appliances of Cloud Router %s in VPC %s: %s",
		len(p.peers), len(p.peerNextHops), routerName, p.network, strings.Join(p.peerNextHops, ", "))
	p.logRoutingMode(ctx, opts...)
	if rounds := apiQPS / float64(len(p.peers)+1); rounds < 1 {
		log.Warnf("--gcp-api-qps %v allows %.2f learned route polls per second when all %d BGP sessions change at once (e.g. during a CUDN creation burst); T1/T1.5 resolution is then ~%v",
			apiQPS, rounds, len(p.peers), time.Duration(float64(time.Second)/rounds).Round(time.Millisecond))
	}
	return p, nil
}

// discoverPeers reads the Cloud Router and keeps its enabled router appliance BGP peers. Other peers
// (Cloud VPN, Interconnect) do not advertise the cluster's networks, so they would block T1.5.
func (p *GCPCloudRouterProvider) discoverPeers(ctx context.Context) error {
	if err := p.limiter.Wait(ctx); err != nil {
		return err
	}
	router, err := p.client.Get(ctx, &computepb.GetRouterRequest{Project: p.projectID, Region: p.region, Router: p.routerName})
	if err != nil {
		return fmt.Errorf("failed to read Cloud Router %s: %w", p.routerPath(), err)
	}
	p.network = path.Base(router.GetNetwork())
	p.networkProject = p.projectID
	parts := strings.Split(router.GetNetwork(), "/") // .../projects/<project>/global/networks/<network>
	if i := slices.Index(parts, "projects"); i >= 0 && i+1 < len(parts) {
		p.networkProject = parts[i+1]
	}

	nextHops := map[string]bool{}
	for _, peer := range router.GetBgpPeers() {
		if peer.GetRouterApplianceInstance() == "" || peer.GetPeerIpAddress() == "" || peer.GetEnable() == computepb.RouterBgpPeer_FALSE.String() {
			continue
		}
		p.peers = append(p.peers, peer.GetName())
		p.sessionNextHop[peer.GetName()] = peer.GetPeerIpAddress()
		nextHops[peer.GetPeerIpAddress()] = true
	}
	if len(p.peers) == 0 {
		return fmt.Errorf("cloud Router %s has no enabled router appliance BGP peers", p.routerPath())
	}
	for ip := range nextHops {
		p.peerNextHops = append(p.peerNextHops, ip)
	}
	slices.Sort(p.peers)
	slices.Sort(p.peerNextHops)
	return nil
}

// logRoutingMode reads and logs the VPC's dynamic routing mode, which decides where the Cloud Router programs its
// dynamic routes: bestRoutes, and so T3/T3.5, only covers the Cloud Router's own region. The mode only informs the
// reader of the results, so failing to read it is a warning.
func (p *GCPCloudRouterProvider) logRoutingMode(ctx context.Context, opts ...option.ClientOption) {
	networks, err := compute.NewNetworksRESTClient(ctx, opts...)
	if err != nil {
		log.Warnf("Cannot read the dynamic routing mode of VPC %s: %v", p.network, err)
		return
	}
	defer networks.Close()
	if err := p.limiter.Wait(ctx); err != nil {
		log.Warnf("Cannot read the dynamic routing mode of VPC %s: %v", p.network, err)
		return
	}
	network, err := networks.Get(ctx, &computepb.GetNetworkRequest{Project: p.networkProject, Network: p.network})
	if err != nil {
		log.Warnf("Cannot read the dynamic routing mode of VPC %s (needs compute.networks.get on project %s): %v", p.network, p.networkProject, err)
		return
	}
	p.routingMode = network.GetRoutingConfig().GetRoutingMode()
	switch p.routingMode {
	case computepb.NetworkRoutingConfig_GLOBAL.String():
		log.Infof("VPC %s dynamic routing mode is GLOBAL: routes are also programmed in other regions, but T3/T3.5 only cover region %s", p.network, p.region)
	case computepb.NetworkRoutingConfig_REGIONAL.String():
		log.Infof("VPC %s dynamic routing mode is REGIONAL: routes are programmed only in region %s, which T3/T3.5 cover", p.network, p.region)
	default:
		log.Infof("VPC %s dynamic routing mode is %q; T3/T3.5 only cover region %s", p.network, p.routingMode, p.region)
	}
}

// routerPath returns the Cloud Router's identifier for log and error messages.
func (p *GCPCloudRouterProvider) routerPath() string {
	return fmt.Sprintf("projects/%s/regions/%s/routers/%s", p.projectID, p.region, p.routerName)
}

// GetRoutes returns the routes the Cloud Router currently learns from its BGP sessions (T1/T1.5).
// One getRouterStatus call reads each session's learned route count; only sessions whose count changed since their
// last listing are listed again (in parallel), and every session at least every fullRelistEvery, since an addition
// and a withdrawal in the same poll leave the count unchanged. Each session is stamped when its own listing returns
// a prefix: FirstSeen is the earliest session sighting, AllSeen the latest first sighting once every session has
// learned the prefix. Sessions not listed in a round contribute the prefixes of their last listing.
// If any query fails the round is reported as an error, since it is not a complete snapshot;
// sightings from the sessions that answered are kept, so no first sighting is lost.
func (p *GCPCloudRouterProvider) GetRoutes(ctx context.Context) ([]RouteInfo, error) {
	roundStart := time.Now()
	counts, err := p.learnedRouteCounts(ctx)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	full := roundStart.Sub(p.lastFullList) >= p.fullRelistEvery
	up := p.upPeers()
	var toList []string
	for _, peer := range up {
		count, reported := counts[peer]
		listedCount, listed := p.learnedCount[peer]
		if full || !reported || !listed || count != listedCount {
			toList = append(toList, peer)
		}
	}
	p.mu.Unlock()

	var (
		mu        sync.Mutex
		wg        sync.WaitGroup
		durations []time.Duration
		errs      []error
	)
	for _, peer := range toList {
		wg.Go(func() {
			if err := p.limiter.Wait(ctx); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
				return
			}
			start := time.Now()
			prefixes, err := p.learnedRoutes(ctx, peer)
			at := time.Now().UTC()
			mu.Lock()
			if err != nil {
				errs = append(errs, err)
				mu.Unlock()
				return
			}
			durations = append(durations, at.Sub(start))
			mu.Unlock()

			p.mu.Lock()
			defer p.mu.Unlock()
			if !p.upSessions[peer] {
				return // went down meanwhile: do not bring its listing back
			}
			count, reported := counts[peer]
			if listedCount, listed := p.learnedCount[peer]; listed && reported && count == listedCount {
				logMissedChange(peer, p.learned[peer], prefixes)
			}
			p.learned[peer] = prefixes
			if reported {
				p.learnedCount[peer] = count
			} else {
				delete(p.learnedCount, peer)
			}
			for prefix := range prefixes {
				p.ribSeen.record(prefix, peer, at)
			}
		})
	}
	wg.Wait()
	logQueryDurations("Learned routes (T1/T1.5)", durations)
	log.Debugf("Learned routes: listed %d of %d BGP sessions up (full re-list: %v)", len(toList), len(up), full)
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if full {
		p.lastFullList = roundStart
	}
	// Sessions that are down have no listing (updateSessions drops it), so only up sessions contribute
	current := map[string]bool{}
	for _, prefixes := range p.learned {
		for prefix := range prefixes {
			current[prefix] = true
		}
	}
	up = p.upPeers()
	routes := make([]RouteInfo, 0, len(current))
	for prefix := range current {
		first, all := p.ribSeen.spanOf(prefix, up)
		routes = append(routes, RouteInfo{Prefix: prefix, FirstSeen: first, AllSeen: all})
	}
	return routes, nil
}

// learnedRouteCounts returns each BGP session's numLearnedRoutes from one getRouterStatus call.
func (p *GCPCloudRouterProvider) learnedRouteCounts(ctx context.Context) (map[string]uint32, error) {
	status, _, err := p.routerStatus(ctx, "Learned route counts (T1/T1.5 change detection)")
	if err != nil {
		return nil, err
	}
	counts := map[string]uint32{}
	for _, peer := range status.GetBgpPeerStatus() {
		counts[peer.GetName()] = peer.GetNumLearnedRoutes()
	}
	return counts, nil
}

// routerStatus calls getRouterStatus, updates which sessions are up, and returns the status with the time it was
// received. what names the query in the duration log.
func (p *GCPCloudRouterProvider) routerStatus(ctx context.Context, what string) (*computepb.RouterStatus, time.Time, error) {
	if err := p.limiter.Wait(ctx); err != nil {
		return nil, time.Time{}, err
	}
	start := time.Now()
	resp, err := p.client.GetRouterStatus(ctx, &computepb.GetRouterStatusRouterRequest{
		Project: p.projectID, Region: p.region, Router: p.routerName,
	})
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("failed to read status of Cloud Router %s: %w", p.routerPath(), err)
	}
	at := time.Now().UTC()
	logQueryDurations(what, []time.Duration{at.Sub(start)})
	p.updateSessions(resp.GetResult())
	return resp.GetResult(), at, nil
}

// updateSessions makes T1.5/T3.5 count only the router appliance sessions getRouterStatus reports UP. A session that
// is down or was removed (absent from the status) would otherwise block them forever. Its listing is dropped, so it
// is listed again as soon as it is back up. If no session is reported UP, every configured session counts, since a
// status without session states would otherwise stop T1 polling altogether.
func (p *GCPCloudRouterProvider) updateSessions(status *computepb.RouterStatus) {
	up := map[string]bool{}
	for _, peer := range status.GetBgpPeerStatus() {
		if peer.GetStatus() == computepb.RouterStatusBgpPeerStatus_UP.String() && slices.Contains(p.peers, peer.GetName()) {
			up[peer.GetName()] = true
		}
	}
	noneUp := len(up) == 0
	if noneUp {
		for _, peer := range p.peers {
			up[peer] = true
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if maps.Equal(up, p.upSessions) && noneUp == p.noneUp {
		return
	}
	p.upSessions, p.noneUp = up, noneUp
	var down []string
	for _, peer := range p.peers {
		if !up[peer] {
			down = append(down, peer)
			delete(p.learned, peer)
			delete(p.learnedCount, peer)
		}
	}
	switch {
	case noneUp:
		log.Warnf("Cloud Router %s reports no router appliance BGP session UP; T1.5/T3.5 count all %d configured sessions", p.routerPath(), len(p.peers))
	case len(down) == 0:
		log.Infof("BGP sessions counted for T1.5/T3.5: all %d up", len(p.peers))
	default:
		log.Infof("BGP sessions counted for T1.5/T3.5: %d of %d up; down or removed: %s", len(up), len(p.peers), strings.Join(down, ", "))
	}
}

// upPeers returns the sessions that count for T1.5, in order. Callers hold p.mu.
func (p *GCPCloudRouterProvider) upPeers() []string {
	var up []string
	for _, peer := range p.peers {
		if p.upSessions[peer] {
			up = append(up, peer)
		}
	}
	return up
}

// upNextHops returns the router appliance IPs with at least one session up; they count for T3.5. Callers hold p.mu.
func (p *GCPCloudRouterProvider) upNextHops() []string {
	var nextHops []string
	for _, peer := range p.upPeers() {
		if ip := p.sessionNextHop[peer]; !slices.Contains(nextHops, ip) {
			nextHops = append(nextHops, ip)
		}
	}
	slices.Sort(nextHops)
	return nextHops
}

// logMissedChange reports prefixes a full re-list found on a session whose learned route count had not changed:
// change detection missed them, so their T1/T1.5 are late by up to gcpFullRelistInterval.
func logMissedChange(peer string, before, after map[string]bool) {
	var added []string
	for prefix := range after {
		if !before[prefix] {
			added = append(added, prefix)
		}
	}
	if len(added) > 0 {
		slices.Sort(added)
		log.Infof("T1 change detection: BGP session %s learned %d prefixes without a numLearnedRoutes change (%s); their T1/T1.5 may be late by up to %v",
			peer, len(added), strings.Join(added, ", "), gcpFullRelistInterval)
	}
}

// learnedRoutes returns the IPv4 prefixes the Cloud Router learned from one BGP session.
func (p *GCPCloudRouterProvider) learnedRoutes(ctx context.Context, peer string) (map[string]bool, error) {
	it := p.client.ListBgpRoutes(ctx, &computepb.ListBgpRoutesRoutersRequest{
		Project:       p.projectID,
		Region:        p.region,
		Router:        p.routerName,
		Peer:          proto.String(peer),
		RouteType:     proto.String(computepb.ListBgpRoutesRoutersRequest_LEARNED.String()),
		AddressFamily: proto.String(computepb.ListBgpRoutesRoutersRequest_IPV4.String()),
	})
	prefixes := map[string]bool{}
	for {
		route, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return prefixes, nil
		}
		if err != nil {
			return nil, fmt.Errorf("failed to list routes learned from BGP peer %s: %w", peer, err)
		}
		if prefix := route.GetDestination().GetPrefix(); prefix != "" {
			prefixes[prefix] = true
		}
	}
}

// CheckRouteTables reads the dynamic routes the Cloud Router programmed into its VPC (T3/T3.5).
// FirstSeen is when a subnet was first programmed via any router appliance; AllSeen is set once it is
// programmed via every one with a session up (when the last of those next hops first had it).
func (p *GCPCloudRouterProvider) CheckRouteTables(ctx context.Context, subnets []string) (map[string]RouteTableStatus, error) {
	status, at, err := p.routerStatus(ctx, "VPC dynamic routes (T3/T3.5)")
	if err != nil {
		return nil, err
	}

	// With global dynamic routing, bestRoutes also holds routes from other regions' Cloud Routers;
	// only next hops of this router's peers count.
	wanted := map[string]bool{}
	for _, subnet := range subnets {
		wanted[subnet] = true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, route := range status.GetBestRoutes() {
		nextHop := route.GetNextHopIp()
		if wanted[route.GetDestRange()] && slices.Contains(p.peerNextHops, nextHop) {
			p.tableSeen.record(route.GetDestRange(), nextHop, at)
		}
	}
	for _, route := range status.GetBestRoutesForRouter() {
		dest := route.GetDestRange()
		if wanted[dest] && slices.Contains(p.peerNextHops, route.GetNextHopIp()) && p.routerBestSeen[dest].IsZero() {
			p.routerBestSeen[dest] = at
		}
	}

	found := make(map[string]RouteTableStatus, len(subnets))
	upNextHops := p.upNextHops()
	for _, subnet := range subnets {
		first, all := p.tableSeen.spanOf(subnet, upNextHops)
		found[subnet] = RouteTableStatus{FirstSeen: first, AllSeen: all}
		logRouterBestVsProgrammed(subnet, p.routerBestSeen[subnet], first, at)
	}
	return found, nil
}

// logRouterBestVsProgrammed logs, in the poll where it happens, a subnet's first appearance in bestRoutesForRouter
// (selected by the Cloud Router, maybe not programmed yet) and in bestRoutes (programmed into the VPC, T3), to
// find out whether the two ever differ, i.e. whether bestRoutesForRouter could serve as T2.
func logRouterBestVsProgrammed(subnet string, selected, programmed, now time.Time) {
	clock := now.Format("15:04:05.000")
	switch {
	case programmed.Equal(now) && selected.IsZero():
		log.Infof("T2 test: %s programmed (bestRoutes) at %s, not in bestRoutesForRouter yet", subnet, clock)
	case programmed.Equal(now):
		log.Infof("T2 test: %s programmed (bestRoutes) at %s, %v after it appeared in bestRoutesForRouter", subnet, clock, now.Sub(selected))
	case selected.Equal(now) && programmed.IsZero():
		log.Infof("T2 test: %s in bestRoutesForRouter at %s, not programmed (bestRoutes) yet", subnet, clock)
	case selected.Equal(now):
		log.Infof("T2 test: %s in bestRoutesForRouter at %s, %v after it was programmed (bestRoutes)", subnet, clock, now.Sub(programmed))
	}
}

// ReportsFIB is false: GCP exposes no Cloud Router FIB state, only the dynamic routes in the VPC.
func (p *GCPCloudRouterProvider) ReportsFIB() bool { return false }

// Reset forgets the learned route and VPC dynamic route sightings.
func (p *GCPCloudRouterProvider) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ribSeen = sightings{}
	p.tableSeen = sightings{}
	p.routerBestSeen = map[string]time.Time{}
	// The next round lists every session again, so routes still learned are sighted afresh
	p.learned = map[string]map[string]bool{}
	p.learnedCount = map[string]uint32{}
	p.lastFullList = time.Time{}
}
