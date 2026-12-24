package api

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

type nameDetector string

func (name nameDetector) Evaluate(event Event) []DetectionMatch {
	if event.Process.Name != string(name) {
		return nil
	}
	return []DetectionMatch{{RuleID: "TEST-1", RuleName: "Test rule", Severity: "high"}}
}

type processSpec struct {
	pid    int
	name   string
	parent int
}

type decodedInvestigation struct {
	Investigation
	Timeline    []TimelineEvent    `json:"timeline"`
	ProcessTree []*ProcessNode     `json:"process_tree"`
	Context     InvestigationScope `json:"context"`
}

var contextEpoch = time.Date(2026, 8, 9, 13, 0, 0, 0, time.UTC)

func startOf(pid int) time.Time { return contextEpoch.Add(time.Duration(pid) * time.Second) }

func processFor(pid int, name string) Process {
	start := startOf(pid).UnixMilli()
	return Process{EntityID: fmt.Sprintf("proc_%d_%d", pid, start), PID: pid, StartTimeUnixMS: start, Name: name}
}

func investigate(t *testing.T, specs []processSpec) decodedInvestigation {
	t.Helper()
	server, host := serverWithHost(t, nameDetector("evil.exe"))
	for _, spec := range specs {
		ingestProcess(t, server, host, spec)
	}
	return onlyInvestigation(t, server)
}

func serverWithHost(t *testing.T, detector Detector) (*Server, registeredHost) {
	t.Helper()
	server := newTestServer(NewMemoryRepository(), "bootstrap-secret", WithDetector(detector))
	return server, registerHost(t, server, "lab", "0.1.0", false, http.StatusCreated)
}

func ingestProcess(t *testing.T, server *Server, host registeredHost, spec processSpec) {
	t.Helper()
	event := map[string]any{
		"event_id": fmt.Sprintf("evt-%s-%d", spec.name, spec.pid), "event_type": "process_start", "timestamp": startOf(spec.pid),
		"source": "test", "schema_version": "1.0.0", "process": processFor(spec.pid, spec.name), "raw": map[string]any{},
	}
	if spec.parent != 0 {
		event["parent"] = processFor(spec.parent, fmt.Sprintf("p%d", spec.parent))
	}
	perform(t, server, request(t, http.MethodPost, "/api/v1/hosts/"+host.ID+"/events", event, host.AgentToken, ""), http.StatusCreated)
}

func onlyInvestigation(t *testing.T, server *Server) decodedInvestigation {
	t.Helper()
	var list []Investigation
	decode(t, perform(t, server, request(t, http.MethodGet, "/api/v1/investigations", nil, testAnalystToken, ""), http.StatusOK), &list)
	if len(list) != 1 {
		t.Fatalf("investigations = %#v", list)
	}
	var view decodedInvestigation
	decode(t, perform(t, server, request(t, http.MethodGet, "/api/v1/investigations/"+list[0].ID, nil, testAnalystToken, ""), http.StatusOK), &view)
	return view
}

func timelineSummary(view decodedInvestigation) []string {
	summary := []string{}
	for _, event := range view.Timeline {
		summary = append(summary, event.Role+":"+event.Process.Name)
	}
	return summary
}

func treeSummary(nodes []*ProcessNode) string {
	parts := []string{}
	for _, node := range nodes {
		text := node.Process.Name
		if !node.Observed {
			text += "?"
		}
		if len(node.Children) > 0 {
			text += "(" + treeSummary(node.Children) + ")"
		}
		parts = append(parts, text)
	}
	return strings.Join(parts, " ")
}

func TestInvestigationIncludesLineageButNotUnrelatedProcesses(t *testing.T) {
	view := investigate(t, []processSpec{
		{1, "explorer.exe", 90}, {2, "word.exe", 1}, {3, "evil.exe", 2}, {4, "cmd.exe", 3}, {5, "whoami.exe", 4}, {6, "sibling.exe", 2}, {7, "unrelated.exe", 0},
	})
	wantTimeline := []string{"ancestor:explorer.exe", "ancestor:word.exe", "evidence:evil.exe", "descendant:cmd.exe", "descendant:whoami.exe"}
	if got := timelineSummary(view); !reflect.DeepEqual(got, wantTimeline) {
		t.Fatalf("timeline = %v, want %v", got, wantTimeline)
	}
	if got, want := treeSummary(view.ProcessTree), "p90?(explorer.exe(word.exe(evil.exe(cmd.exe(whoami.exe)))))"; got != want {
		t.Fatalf("tree = %s, want %s", got, want)
	}
	if !reflect.DeepEqual(view.EvidenceEventIDs, []string{"evt-evil.exe-3"}) {
		t.Fatalf("evidence = %v", view.EvidenceEventIDs)
	}
	if view.Context.Truncated {
		t.Fatal("complete context must not be reported as truncated")
	}
	root := view.ProcessTree[0]
	if root.Role != "ancestor" || root.EventID != "" || root.Children[0].EventID != "evt-explorer.exe-1" {
		t.Fatalf("root = %#v", root)
	}
}

func TestInvestigationContextDoesNotDependOnArrivalOrder(t *testing.T) {
	specs := []processSpec{{1, "explorer.exe", 0}, {2, "word.exe", 1}, {3, "evil.exe", 2}, {4, "b.exe", 3}, {5, "a.exe", 3}, {6, "leaf.exe", 5}}
	want := investigate(t, specs)
	random := rand.New(rand.NewSource(1))
	for range 25 {
		random.Shuffle(len(specs), func(i, j int) { specs[i], specs[j] = specs[j], specs[i] })
		got := investigate(t, specs)
		if !reflect.DeepEqual(timelineSummary(got), timelineSummary(want)) || treeSummary(got.ProcessTree) != treeSummary(want.ProcessTree) {
			t.Fatalf("order %v: timeline = %v, tree = %s", specs, timelineSummary(got), treeSummary(got.ProcessTree))
		}
	}
	if got := treeSummary(want.ProcessTree); got != "explorer.exe(word.exe(evil.exe(b.exe a.exe(leaf.exe))))" {
		t.Fatalf("tree = %s", got)
	}
}

func TestInvestigationGrowsWhenRelatedEventsArriveLater(t *testing.T) {
	server, host := serverWithHost(t, nameDetector("evil.exe"))
	ingestProcess(t, server, host, processSpec{3, "evil.exe", 2})
	if got := treeSummary(onlyInvestigation(t, server).ProcessTree); got != "p2?(evil.exe)" {
		t.Fatalf("initial tree = %s", got)
	}
	ingestProcess(t, server, host, processSpec{4, "child.exe", 3})
	ingestProcess(t, server, host, processSpec{2, "word.exe", 1})
	if got := treeSummary(onlyInvestigation(t, server).ProcessTree); got != "p1?(word.exe(evil.exe(child.exe)))" {
		t.Fatalf("grown tree = %s", got)
	}
}

func TestInvestigationTerminatesOnCyclicLineage(t *testing.T) {
	cases := map[string]struct {
		specs []processSpec
		tree  string
	}{
		"self parent":              {[]processSpec{{3, "evil.exe", 3}}, "evil.exe"},
		"two process cycle":        {[]processSpec{{2, "a.exe", 3}, {3, "evil.exe", 2}}, "a.exe(evil.exe)"},
		"three process cycle":      {[]processSpec{{1, "a.exe", 3}, {2, "b.exe", 1}, {3, "evil.exe", 2}}, "a.exe(b.exe(evil.exe))"},
		"cycle above the evidence": {[]processSpec{{1, "a.exe", 2}, {2, "b.exe", 1}, {3, "evil.exe", 2}}, "a.exe(b.exe(evil.exe))"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			reversed := append([]processSpec(nil), test.specs...)
			for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
				reversed[i], reversed[j] = reversed[j], reversed[i]
			}
			for _, specs := range [][]processSpec{test.specs, reversed} {
				view := investigate(t, specs)
				if got := treeSummary(view.ProcessTree); got != test.tree {
					t.Fatalf("tree = %s, want %s", got, test.tree)
				}
				if len(view.Timeline) != len(specs) {
					t.Fatalf("timeline = %v", timelineSummary(view))
				}
			}
		})
	}
}

func TestInvestigationContextIsBounded(t *testing.T) {
	t.Run("ancestors", func(t *testing.T) {
		specs := []processSpec{}
		for pid := 1; pid < 40; pid++ {
			specs = append(specs, processSpec{pid, fmt.Sprintf("a%d", pid), pid - 1})
		}
		view := investigate(t, append(specs, processSpec{40, "evil.exe", 39}))
		if len(view.Timeline) != maxAncestors+1 || !view.Context.Truncated || view.Context.MaxAncestors != maxAncestors {
			t.Fatalf("timeline = %d events, context = %#v", len(view.Timeline), view.Context)
		}
	})
	t.Run("descendant depth", func(t *testing.T) {
		specs := []processSpec{{1, "evil.exe", 0}}
		for pid := 2; pid < 40; pid++ {
			specs = append(specs, processSpec{pid, "d", pid - 1})
		}
		view := investigate(t, specs)
		if len(view.Timeline) != maxDescendantDepth+1 || !view.Context.Truncated {
			t.Fatalf("timeline = %d events, context = %#v", len(view.Timeline), view.Context)
		}
	})
	t.Run("descendant count keeps the earliest", func(t *testing.T) {
		specs := []processSpec{{1, "evil.exe", 0}}
		for pid := maxDescendants + 20; pid > 1; pid-- {
			specs = append(specs, processSpec{pid, "d", 1})
		}
		view := investigate(t, specs)
		if len(view.Timeline) != maxDescendants+1 || !view.Context.Truncated {
			t.Fatalf("timeline = %d events, context = %#v", len(view.Timeline), view.Context)
		}
		if last := view.Timeline[len(view.Timeline)-1].Process.PID; last != maxDescendants+1 {
			t.Fatalf("last kept descendant = %d", last)
		}
	})
	t.Run("exactly at the limit", func(t *testing.T) {
		specs := []processSpec{{1, "evil.exe", 0}}
		for pid := 2; pid <= maxDescendants+1; pid++ {
			specs = append(specs, processSpec{pid, "d", 1})
		}
		if view := investigate(t, specs); len(view.Timeline) != maxDescendants+1 || view.Context.Truncated {
			t.Fatalf("timeline = %d events, context = %#v", len(view.Timeline), view.Context)
		}
	})
}

func TestInvestigationShowsAReobservedProcessOnce(t *testing.T) {
	view := investigate(t, []processSpec{{2, "word.exe", 1}, {2, "word-again.exe", 1}, {3, "evil.exe", 2}})
	if len(view.Timeline) != 2 || treeSummary(view.ProcessTree) != "p1?("+view.Timeline[0].Process.Name+"(evil.exe))" {
		t.Fatalf("timeline = %v, tree = %s", timelineSummary(view), treeSummary(view.ProcessTree))
	}
}

func TestInvestigationOrdersSimultaneousEventsByLineage(t *testing.T) {
	repo := NewMemoryRepository()
	server := newTestServer(repo, "bootstrap-secret")
	if err := repo.CreateHost(Host{ID: "host-a", TenantID: "tenant-a", AgentToken: "agent-a"}); err != nil {
		t.Fatal(err)
	}
	parent, child := Process{EntityID: "parent", PID: 1, Name: "parent"}, Process{EntityID: "child", PID: 2, Name: "child"}
	for _, event := range []Event{
		{ID: "a", TenantID: "tenant-a", HostID: "host-a", Timestamp: contextEpoch, Process: child, Parent: &parent, Raw: json.RawMessage(`{}`)},
		{ID: "b", TenantID: "tenant-a", HostID: "host-a", Timestamp: contextEpoch, Process: parent, Raw: json.RawMessage(`{}`)},
	} {
		if _, err := repo.SaveEvent(event); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.SaveInvestigation(Investigation{ID: "inv", TenantID: "tenant-a", HostID: "host-a", EvidenceEventIDs: []string{"a"}}); err != nil {
		t.Fatal(err)
	}
	if got, want := timelineSummary(onlyInvestigation(t, server)), []string{"ancestor:parent", "evidence:child"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("timeline = %v, want %v", got, want)
	}
}

func TestInvestigationNeverIncludesAnotherHost(t *testing.T) {
	server, first := serverWithHost(t, nameDetector("evil.exe"))
	second := registerHost(t, server, "other", "0.1.0", false, http.StatusCreated)
	ingestProcess(t, server, first, processSpec{3, "evil.exe", 2})
	ingestProcess(t, server, second, processSpec{2, "other-host-parent.exe", 1})
	ingestProcess(t, server, second, processSpec{4, "other-host-child.exe", 3})
	if got := treeSummary(onlyInvestigation(t, server).ProcessTree); got != "p2?(evil.exe)" {
		t.Fatalf("tree = %s", got)
	}
}
