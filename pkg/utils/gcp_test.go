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
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"google.golang.org/api/option"
)

const gcpRouterPath = "/compute/v1/projects/proj/regions/us-central1/routers/rtr"

// fakeCloudRouter serves the Cloud Router REST endpoints the provider uses.
type fakeCloudRouter struct {
	mu         sync.Mutex
	learned    map[string][]string // BGP session -> learned prefixes
	bestRoutes []map[string]string // destRange, nextHopIp
}

func (f *fakeCloudRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var body any
	switch r.URL.Path {
	case gcpRouterPath:
		body = map[string]any{
			"network": "https://www.googleapis.com/compute/v1/projects/proj/global/networks/vpc",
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
		body = map[string]any{"result": map[string]any{"bestRoutes": f.bestRoutes}}
	case gcpRouterPath + "/listBgpRoutes":
		q := r.URL.Query()
		if q.Get("routeType") != "LEARNED" || q.Get("addressFamily") != "IPV4" {
			http.Error(w, "unexpected query "+r.URL.RawQuery, http.StatusBadRequest)
			return
		}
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
	if len(p.ribSeen) != 0 {
		t.Errorf("Reset kept sightings: %v", p.ribSeen)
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
