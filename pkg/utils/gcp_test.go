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
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/api/option"
)

const gcpRouterPath = "/compute/v1/projects/proj/regions/us-central1/routers/rtr"

// fakeCloudRouter serves the Cloud Router REST endpoints the provider uses.
type fakeCloudRouter struct {
	mu         sync.Mutex
	learned    map[string][]string // BGP session -> learned prefixes
	bestRoutes []map[string]string // destRange, nextHopIp
	routerBest []map[string]string // bestRoutesForRouter: destRange, nextHopIp
	listCalls  map[string]int      // BGP session -> listBgpRoutes calls
	down       map[string]bool     // BGP sessions reported DOWN
	removed    map[string]bool     // BGP sessions deleted from the Cloud Router: absent from the status, not listable
	noStatus   bool                // report no session states at all
	netProject string              // project of the VPC network if not the router's (Shared VPC)
	routing    string              // VPC dynamic routing mode; the network is not found if empty
}

func (f *fakeCloudRouter) networkProject() string {
	if f.netProject != "" {
		return f.netProject
	}
	return "proj"
}

// routerApplianceSessions are the enabled router appliance sessions of the fake Cloud Router.
var routerApplianceSessions = []string{"node-a-0", "node-a-1", "node-b-0"}

func (f *fakeCloudRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var body any
	switch r.URL.Path {
	case "/compute/v1/projects/" + f.networkProject() + "/global/networks/vpc":
		if f.routing == "" {
			http.NotFound(w, r)
			return
		}
		body = map[string]any{"name": "vpc", "routingConfig": map[string]string{"routingMode": f.routing}}
	case gcpRouterPath:
		body = map[string]any{
			"network": "https://www.googleapis.com/compute/v1/projects/" + f.networkProject() + "/global/networks/vpc",
			"bgpPeers": []map[string]string{
				// Two sessions per node, both with the node IP as peer IP
				{"name": "node-a-0", "peerIpAddress": "10.0.0.2", "routerApplianceInstance": "node-a"},
				{"name": "node-a-1", "peerIpAddress": "10.0.0.2", "routerApplianceInstance": "node-a"},
				{"name": "node-b-0", "peerIpAddress": "10.0.0.3", "routerApplianceInstance": "node-b", "enable": "TRUE"},
				// Ignored: disabled, and not a router appliance
				{"name": "node-c-0", "peerIpAddress": "10.0.0.4", "routerApplianceInstance": "node-c", "enable": "FALSE"},
				{"name": "vpn", "peerIpAddress": "169.254.0.2"},
			},
		}
	case gcpRouterPath + "/getRouterStatus":
		var peerStatus []map[string]any
		for _, peer := range routerApplianceSessions {
			if f.removed[peer] || f.noStatus {
				continue
			}
			status := "UP"
			if f.down[peer] {
				status = "DOWN"
			}
			peerStatus = append(peerStatus, map[string]any{"name": peer, "status": status, "numLearnedRoutes": len(f.learned[peer])})
		}
		body = map[string]any{"result": map[string]any{
			"bestRoutes": f.bestRoutes, "bestRoutesForRouter": f.routerBest, "bgpPeerStatus": peerStatus,
		}}
	case gcpRouterPath + "/listBgpRoutes":
		q := r.URL.Query()
		if q.Get("routeType") != "LEARNED" || q.Get("addressFamily") != "IPV4" {
			http.Error(w, "unexpected query "+r.URL.RawQuery, http.StatusBadRequest)
			return
		}
		if f.removed[q.Get("peer")] {
			http.NotFound(w, r)
			return
		}
		if f.listCalls == nil {
			f.listCalls = map[string]int{}
		}
		f.listCalls[q.Get("peer")]++
		var result []map[string]any
		for _, prefix := range f.learned[q.Get("peer")] {
			result = append(result, map[string]any{"destination": map[string]string{"prefix": prefix}})
		}
		body = map[string]any{"result": result}
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func newTestGCPProvider(t *testing.T, fake *fakeCloudRouter) *GCPCloudRouterProvider {
	t.Helper()
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	p, err := newGCPCloudRouterProvider("proj", "us-central1", "rtr", 1000,
		option.WithEndpoint(srv.URL), option.WithoutAuthentication(), option.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("creating provider: %v", err)
	}
	t.Cleanup(func() { p.client.Close() })
	return p
}

func TestGCPDiscoverPeers(t *testing.T) {
	p := newTestGCPProvider(t, &fakeCloudRouter{})
	if p.network != "vpc" {
		t.Errorf("network = %q, want vpc", p.network)
	}
	if want := []string{"node-a-0", "node-a-1", "node-b-0"}; !slices.Equal(p.peers, want) {
		t.Errorf("peers = %v, want %v", p.peers, want)
	}
	if want := []string{"10.0.0.2", "10.0.0.3"}; !slices.Equal(p.peerNextHops, want) {
		t.Errorf("peerNextHops = %v, want %v", p.peerNextHops, want)
	}
	// The routing mode is only logged: a network that cannot be read does not fail the provider
	if p.routingMode != "" {
		t.Errorf("routingMode = %q for an unreadable network, want empty", p.routingMode)
	}
}

func TestGCPRoutingMode(t *testing.T) {
	// Shared VPC: the network lives in the host project named in the router's network URL
	p := newTestGCPProvider(t, &fakeCloudRouter{netProject: "host", routing: "GLOBAL"})
	if p.networkProject != "host" || p.routingMode != "GLOBAL" {
		t.Errorf("networkProject %q, routingMode %q; want host, GLOBAL", p.networkProject, p.routingMode)
	}
}

func TestGCPGetRoutes(t *testing.T) {
	fake := &fakeCloudRouter{learned: map[string][]string{
		"node-a-0": {"172.16.0.0/16", "172.17.0.0/16"},
		"node-a-1": {"172.16.0.0/16"},
		"node-b-0": {"172.16.0.0/16"},
	}}
	p := newTestGCPProvider(t, fake)
	routes, err := p.GetRoutes(context.Background())
	if err != nil {
		t.Fatalf("GetRoutes: %v", err)
	}
	byPrefix := map[string]RouteInfo{}
	for _, r := range routes {
		byPrefix[r.Prefix] = r
	}
	if r := byPrefix["172.16.0.0/16"]; r.FirstSeen.IsZero() || r.AllSeen.IsZero() {
		t.Errorf("172.16.0.0/16 learned from every session: got %+v", r)
	}
	if r := byPrefix["172.17.0.0/16"]; r.FirstSeen.IsZero() || !r.AllSeen.IsZero() {
		t.Errorf("172.17.0.0/16 learned from one session: got %+v", r)
	}

	// A later round keeps the first sightings
	first := byPrefix["172.17.0.0/16"].FirstSeen
	routes, err = p.GetRoutes(context.Background())
	if err != nil {
		t.Fatalf("GetRoutes: %v", err)
	}
	for _, r := range routes {
		if r.Prefix == "172.17.0.0/16" && !r.FirstSeen.Equal(first) {
			t.Errorf("FirstSeen changed from %v to %v", first, r.FirstSeen)
		}
	}

	p.Reset()
	if len(p.ribSeen) != 0 || len(p.learned) != 0 || len(p.learnedCount) != 0 || !p.lastFullList.IsZero() {
		t.Errorf("Reset kept sightings or listings: ribSeen %v, learned %v, counts %v", p.ribSeen, p.learned, p.learnedCount)
	}
}

func TestGCPGetRoutesChangeDetection(t *testing.T) {
	fake := &fakeCloudRouter{learned: map[string][]string{
		"node-a-0": {"172.16.0.0/16"},
		"node-a-1": {"172.16.0.0/16"},
		"node-b-0": {"172.16.0.0/16"},
	}}
	p := newTestGCPProvider(t, fake)
	p.fullRelistEvery = time.Hour
	getRoutes := func() map[string]RouteInfo {
		t.Helper()
		routes, err := p.GetRoutes(context.Background())
		if err != nil {
			t.Fatalf("GetRoutes: %v", err)
		}
		byPrefix := map[string]RouteInfo{}
		for _, r := range routes {
			byPrefix[r.Prefix] = r
		}
		return byPrefix
	}
	update := func(change func()) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		change()
	}
	wantCalls := func(want map[string]int) {
		t.Helper()
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if !maps.Equal(fake.listCalls, want) {
			t.Errorf("listBgpRoutes calls = %v, want %v", fake.listCalls, want)
		}
	}

	// First round lists every session
	if r := getRoutes()["172.16.0.0/16"]; r.AllSeen.IsZero() {
		t.Errorf("172.16.0.0/16 learned from every session: got %+v", r)
	}
	wantCalls(map[string]int{"node-a-0": 1, "node-a-1": 1, "node-b-0": 1})

	// Only the session whose count changed is listed again; the others keep their last listing
	update(func() { fake.learned["node-a-0"] = append(fake.learned["node-a-0"], "172.17.0.0/16") })
	byPrefix := getRoutes()
	if r := byPrefix["172.17.0.0/16"]; r.FirstSeen.IsZero() || !r.AllSeen.IsZero() {
		t.Errorf("172.17.0.0/16 learned from one session: got %+v", r)
	}
	if r := byPrefix["172.16.0.0/16"]; r.AllSeen.IsZero() {
		t.Errorf("172.16.0.0/16 still learned from every session: got %+v", r)
	}
	wantCalls(map[string]int{"node-a-0": 2, "node-a-1": 1, "node-b-0": 1})

	// A withdrawal and an addition in the same poll leave the count unchanged: missed until a full re-list
	update(func() { fake.learned["node-b-0"] = []string{"172.18.0.0/16"} })
	if _, ok := getRoutes()["172.18.0.0/16"]; ok {
		t.Errorf("172.18.0.0/16 reported without a count change or full re-list")
	}
	wantCalls(map[string]int{"node-a-0": 2, "node-a-1": 1, "node-b-0": 1})

	p.fullRelistEvery = 0
	if r := getRoutes()["172.18.0.0/16"]; r.FirstSeen.IsZero() {
		t.Errorf("172.18.0.0/16 after a full re-list: got %+v", r)
	}
	wantCalls(map[string]int{"node-a-0": 3, "node-a-1": 2, "node-b-0": 2})
}

func TestGCPSessionStatus(t *testing.T) {
	fake := &fakeCloudRouter{
		learned: map[string][]string{
			"node-a-0": {"172.16.0.0/16", "172.17.0.0/16"},
			"node-a-1": {"172.16.0.0/16", "172.17.0.0/16"},
			"node-b-0": {"172.16.0.0/16"},
		},
		bestRoutes: []map[string]string{
			{"destRange": "172.16.0.0/16", "nextHopIp": "10.0.0.2"},
			{"destRange": "172.16.0.0/16", "nextHopIp": "10.0.0.3"},
			{"destRange": "172.17.0.0/16", "nextHopIp": "10.0.0.2"},
		},
	}
	p := newTestGCPProvider(t, fake)
	p.fullRelistEvery = time.Hour
	subnets := []string{"172.16.0.0/16", "172.17.0.0/16"}
	poll := func() (map[string]RouteInfo, map[string]RouteTableStatus) {
		t.Helper()
		routes, err := p.GetRoutes(context.Background())
		if err != nil {
			t.Fatalf("GetRoutes: %v", err)
		}
		byPrefix := map[string]RouteInfo{}
		for _, r := range routes {
			byPrefix[r.Prefix] = r
		}
		found, err := p.CheckRouteTables(context.Background(), subnets)
		if err != nil {
			t.Fatalf("CheckRouteTables: %v", err)
		}
		return byPrefix, found
	}
	update := func(change func()) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		change()
	}
	listCalls := func(peer string) int {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return fake.listCalls[peer]
	}

	// All sessions up: 172.17.0.0/16 still lacks node-b-0's session and next hop
	routes, tables := poll()
	if routes["172.16.0.0/16"].AllSeen.IsZero() || !routes["172.17.0.0/16"].AllSeen.IsZero() {
		t.Errorf("T1.5 with every session up: got %+v", routes)
	}
	if !tables["172.17.0.0/16"].AllSeen.IsZero() {
		t.Errorf("T3.5 of 172.17.0.0/16 via one of two nodes: got %+v", tables["172.17.0.0/16"])
	}

	// node-b-0 removed, as by a BGP peer removal: T1.5/T3.5 complete over the remaining sessions, and the removed
	// session is no longer listed (its listing would fail)
	update(func() { fake.removed = map[string]bool{"node-b-0": true} })
	routes, tables = poll()
	if routes["172.17.0.0/16"].AllSeen.IsZero() || tables["172.17.0.0/16"].AllSeen.IsZero() {
		t.Errorf("T1.5/T3.5 after node-b-0 was removed: routes %+v, tables %+v", routes["172.17.0.0/16"], tables["172.17.0.0/16"])
	}
	if n := listCalls("node-b-0"); n != 1 {
		t.Errorf("node-b-0 listed %d times, want 1 (only before its removal)", n)
	}

	// Reported DOWN rather than removed: also not counted
	update(func() { fake.removed = nil; fake.down = map[string]bool{"node-b-0": true} })
	poll()
	if p.upSessions["node-b-0"] {
		t.Errorf("node-b-0 reported DOWN but counted as up")
	}

	// Back up and learning 172.17.0.0/16: listed again right away and counted again
	update(func() {
		fake.down = nil
		fake.learned["node-b-0"] = []string{"172.16.0.0/16", "172.17.0.0/16"}
	})
	routes, _ = poll()
	if n := listCalls("node-b-0"); n != 2 {
		t.Errorf("node-b-0 listed %d times, want 2 (again once back up)", n)
	}
	if !p.upSessions["node-b-0"] || routes["172.17.0.0/16"].AllSeen.IsZero() {
		t.Errorf("node-b-0 back up: upSessions %v, 172.17.0.0/16 %+v", p.upSessions, routes["172.17.0.0/16"])
	}

	// A status without session states: every configured session counts
	update(func() { fake.noStatus = true })
	poll()
	if len(p.upSessions) != len(routerApplianceSessions) {
		t.Errorf("no session states reported: upSessions %v, want all sessions", p.upSessions)
	}
}

func TestGCPCheckRouteTables(t *testing.T) {
	fake := &fakeCloudRouter{bestRoutes: []map[string]string{
		{"destRange": "172.16.0.0/16", "nextHopIp": "10.0.0.2"},
		// Same prefix via another region's Cloud Router peer: ignored
		{"destRange": "172.16.0.0/16", "nextHopIp": "10.9.0.2"},
		{"destRange": "172.17.0.0/16", "nextHopIp": "10.0.0.2"},
		{"destRange": "172.17.0.0/16", "nextHopIp": "10.0.0.3"},
		// Not requested
		{"destRange": "172.18.0.0/16", "nextHopIp": "10.0.0.2"},
	}}
	p := newTestGCPProvider(t, fake)
	subnets := []string{"172.16.0.0/16", "172.17.0.0/16", "172.19.0.0/16"}
	found, err := p.CheckRouteTables(context.Background(), subnets)
	if err != nil {
		t.Fatalf("CheckRouteTables: %v", err)
	}
	if s := found["172.16.0.0/16"]; s.FirstSeen.IsZero() || !s.AllSeen.IsZero() {
		t.Errorf("172.16.0.0/16 via one of two nodes: got %+v", s)
	}
	if s := found["172.17.0.0/16"]; s.FirstSeen.IsZero() || s.AllSeen.IsZero() {
		t.Errorf("172.17.0.0/16 via every node: got %+v", s)
	}
	if s := found["172.19.0.0/16"]; !s.FirstSeen.IsZero() {
		t.Errorf("172.19.0.0/16 not programmed: got %+v", s)
	}
	if _, ok := found["172.18.0.0/16"]; ok {
		t.Errorf("unrequested subnet reported")
	}

	// The second node's route arrives later: AllSeen is set then
	fake.mu.Lock()
	fake.bestRoutes = append(fake.bestRoutes, map[string]string{"destRange": "172.16.0.0/16", "nextHopIp": "10.0.0.3"})
	fake.mu.Unlock()
	found, err = p.CheckRouteTables(context.Background(), subnets)
	if err != nil {
		t.Fatalf("CheckRouteTables: %v", err)
	}
	if s := found["172.16.0.0/16"]; s.AllSeen.IsZero() || !s.AllSeen.After(s.FirstSeen) {
		t.Errorf("172.16.0.0/16 via every node after a second poll: got %+v", s)
	}
}

func TestGCPRouterBestRoutes(t *testing.T) {
	fake := &fakeCloudRouter{routerBest: []map[string]string{
		// Selected by the Cloud Router before it is programmed into the VPC
		{"destRange": "172.16.0.0/16", "nextHopIp": "10.0.0.2"},
		// Another region's Cloud Router peer: ignored
		{"destRange": "172.17.0.0/16", "nextHopIp": "10.9.0.2"},
	}}
	p := newTestGCPProvider(t, fake)
	subnets := []string{"172.16.0.0/16", "172.17.0.0/16"}
	found, err := p.CheckRouteTables(context.Background(), subnets)
	if err != nil {
		t.Fatalf("CheckRouteTables: %v", err)
	}
	selected := p.routerBestSeen["172.16.0.0/16"]
	if selected.IsZero() || !found["172.16.0.0/16"].FirstSeen.IsZero() {
		t.Errorf("172.16.0.0/16 selected but not programmed: selected %v, got %+v", selected, found["172.16.0.0/16"])
	}
	if _, ok := p.routerBestSeen["172.17.0.0/16"]; ok {
		t.Errorf("route via another region's next hop recorded")
	}

	// Programmed in the next poll: the bestRoutesForRouter sighting is kept and comes first
	fake.mu.Lock()
	fake.bestRoutes = []map[string]string{{"destRange": "172.16.0.0/16", "nextHopIp": "10.0.0.2"}}
	fake.mu.Unlock()
	found, err = p.CheckRouteTables(context.Background(), subnets)
	if err != nil {
		t.Fatalf("CheckRouteTables: %v", err)
	}
	if !p.routerBestSeen["172.16.0.0/16"].Equal(selected) || !found["172.16.0.0/16"].FirstSeen.After(selected) {
		t.Errorf("172.16.0.0/16 programmed after it was selected: selected %v, got %+v", p.routerBestSeen["172.16.0.0/16"], found["172.16.0.0/16"])
	}

	p.Reset()
	if len(p.routerBestSeen) != 0 {
		t.Errorf("Reset kept bestRoutesForRouter sightings: %v", p.routerBestSeen)
	}
}
