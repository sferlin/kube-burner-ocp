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

package measurements

import (
	"testing"
	"time"
)

// TestMilestoneLatencies pins that T0-T5 are relative to the BGPRouting's creation and T6 to the peer removal.
func TestMilestoneLatencies(t *testing.T) {
	created := time.Date(2026, 12, 16, 11, 56, 0, 0, time.UTC)
	t5 := created.Add(25 * time.Second)
	removed := t5.Add(30 * time.Second)
	t6 := removed.Add(59 * time.Millisecond)

	route := detectedRoute{t0_NetworkCreated: created.Add(2 * time.Second)}
	pod := podMeasurement{t5_PingSuccess: t5}

	got := map[string]float64{}
	for _, ms := range milestones(route, pod, t6, removed) {
		if !ms.at.IsZero() {
			got[ms.name] = ms.latencyMs(created)
		}
	}
	want := map[string]float64{"T0": 2000, "T5": 25000, "T6": 59}
	for name, latency := range want {
		if got[name] != latency {
			t.Errorf("%s = %vms, want %vms", name, got[name], latency)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got milestones %v, want only %v", got, want)
	}

	// Without a peer removal there is no T6
	for _, ms := range milestones(route, pod, time.Time{}, time.Time{}) {
		if ms.name == "T6" {
			t.Errorf("T6 reported without a peer removal")
		}
	}
}
