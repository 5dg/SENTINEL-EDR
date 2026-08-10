package detectionadapter

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/sentinel-edr/backend/api"
)

func TestYAMLDetectorMapsNormalizedAPIEventAndReturnsExplainableMatch(t *testing.T) {
	detector, err := New(filepath.Join("..", "..", "detection", "testdata", "rules"))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	event := api.Event{
		ID:            "evt-office-powershell-001",
		TenantID:      "tenant-lab",
		HostID:        "host-lab-win11-01",
		EventType:     "process_start",
		Timestamp:     time.Date(2026, 8, 9, 13, 41, 13, 0, time.UTC),
		Source:        "sentinel-agent/process",
		SchemaVersion: "1.0.0",
		Process:       api.Process{EntityID: "proc-powershell", PID: 4821, Name: "powershell.exe", CommandLine: "powershell.exe -EncodedCommand AAA="},
		Parent:        &api.Process{EntityID: "proc-winword", PID: 3012, Name: "WINWORD.EXE"},
		Raw:           json.RawMessage(`{"provider":"test"}`),
	}

	matches := detector.Evaluate(event)

	if len(matches) != 1 || matches[0].RuleID != "SENT-EXEC-001" || matches[0].Severity != "high" {
		t.Fatalf("matches = %#v", matches)
	}
	if len(matches[0].MatchedConditions) != 4 {
		t.Fatalf("matched conditions = %#v", matches[0].MatchedConditions)
	}
}
