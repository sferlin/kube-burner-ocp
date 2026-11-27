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
//     per session as on Azure.
//   - T2: GCP exposes no Cloud Router FIB state, so ReportsFIB is false and T2 is recorded with T3.
//   - T3/T3.5: the dynamic routes the Cloud Router programmed into its VPC (routers.getRouterStatus
//     bestRoutes), per next hop: T3 when the route is programmed via the first node, T3.5 via every node.
//     bestRoutes only lists the best (ECMP) paths, so T3.5 assumes all nodes advertise with equal MED,
//     as OVN-Kubernetes does.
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
	network      string   // VPC network the Cloud Router belongs to
	peers        []string // router appliance BGP session names
	peerNextHops []string // distinct router appliance IPs, the next hops of the dynamic routes they advertise

	mu        sync.Mutex
	ribSeen   sightings // prefix -> BGP session -> when its learned routes first contained the prefix
	tableSeen sightings // subnet -> next hop -> when the VPC dynamic routes first contained it via that next hop
}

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
		client:     client,
		limiter:    rate.NewLimiter(rate.Limit(apiQPS), 1),
		projectID:  projectID,
		region:     region,
		routerName: routerName,
		ribSeen:    sightings{},
		tableSeen:  sightings{},
	}
	if err := p.discoverPeers(ctx); err != nil {
		client.Close()
		return nil, err
	}
	log.Infof("Using %d BGP sessions to %d router appliances of Cloud Router %s in VPC %s: %s",
		len(p.peers), len(p.peerNextHops), routerName, p.network, strings.Join(p.peerNextHops, ", "))
	if rounds := apiQPS / float64(len(p.peers)); rounds < 1 {
		log.Warnf("--gcp-api-qps %v allows %.2f learned route polls per second with %d BGP sessions; T1/T1.5 resolution is ~%v",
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

	nextHops := map[string]bool{}
	for _, peer := range router.GetBgpPeers() {
		if peer.GetRouterApplianceInstance() == "" || peer.GetPeerIpAddress() == "" || peer.GetEnable() == computepb.RouterBgpPeer_FALSE.String() {
			continue
		}
		p.peers = append(p.peers, peer.GetName())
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

// routerPath returns the Cloud Router's identifier for log and error messages.
func (p *GCPCloudRouterProvider) routerPath() string {
	return fmt.Sprintf("projects/%s/regions/%s/routers/%s", p.projectID, p.region, p.routerName)
}

// GetRoutes returns the routes the Cloud Router currently learns from its BGP sessions (T1/T1.5). All sessions
// are queried in parallel and each is stamped when its own query returns a prefix: FirstSeen is the earliest
// session sighting, AllSeen the latest first sighting once every session has learned the prefix.
// If any session query fails the round is reported as an error, since it is not a complete snapshot;
// sightings from the sessions that answered are kept, so no first sighting is lost.
func (p *GCPCloudRouterProvider) GetRoutes(ctx context.Context) ([]RouteInfo, error) {
	var (
		mu        sync.Mutex
		wg        sync.WaitGroup
		current   = map[string]bool{}
		durations []time.Duration
		errs      []error
	)
	for _, peer := range p.peers {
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
			for prefix := range prefixes {
				current[prefix] = true
			}
			durations = append(durations, at.Sub(start))
			mu.Unlock()

			p.mu.Lock()
			defer p.mu.Unlock()
			for prefix := range prefixes {
				p.ribSeen.record(prefix, peer, at)
			}
		})
	}
	wg.Wait()
	logQueryDurations("Learned routes (T1/T1.5)", durations)
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	routes := make([]RouteInfo, 0, len(current))
	for prefix := range current {
		first, all := p.ribSeen.span(prefix, len(p.peers))
		routes = append(routes, RouteInfo{Prefix: prefix, FirstSeen: first, AllSeen: all})
	}
	return routes, nil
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
// programmed via every one of them (when the last next hop first had it).
func (p *GCPCloudRouterProvider) CheckRouteTables(ctx context.Context, subnets []string) (map[string]RouteTableStatus, error) {
	if err := p.limiter.Wait(ctx); err != nil {
		return nil, err
	}
	start := time.Now()
	status, err := p.client.GetRouterStatus(ctx, &computepb.GetRouterStatusRouterRequest{
		Project: p.projectID, Region: p.region, Router: p.routerName,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to read status of Cloud Router %s: %w", p.routerPath(), err)
	}
	at := time.Now().UTC()
	logQueryDurations("VPC dynamic routes (T3/T3.5)", []time.Duration{at.Sub(start)})

	// With global dynamic routing, bestRoutes also holds routes from other regions' Cloud Routers;
	// only next hops of this router's peers count.
	wanted := map[string]bool{}
	for _, subnet := range subnets {
		wanted[subnet] = true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, route := range status.GetResult().GetBestRoutes() {
		nextHop := route.GetNextHopIp()
		if wanted[route.GetDestRange()] && slices.Contains(p.peerNextHops, nextHop) {
			p.tableSeen.record(route.GetDestRange(), nextHop, at)
		}
	}

	found := make(map[string]RouteTableStatus, len(subnets))
	for _, subnet := range subnets {
		first, all := p.tableSeen.span(subnet, len(p.peerNextHops))
		found[subnet] = RouteTableStatus{FirstSeen: first, AllSeen: all}
	}
	return found, nil
}

// ReportsFIB is false: GCP exposes no Cloud Router FIB state, only the dynamic routes in the VPC.
func (p *GCPCloudRouterProvider) ReportsFIB() bool { return false }

// Reset forgets the learned route and VPC dynamic route sightings.
func (p *GCPCloudRouterProvider) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ribSeen = sightings{}
	p.tableSeen = sightings{}
}
