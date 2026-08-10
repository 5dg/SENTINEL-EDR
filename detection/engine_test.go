package detection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestEngineDetectsEncodedPowerShellLaunchedByOffice(t *testing.T) {
	events, err := LoadEvents(filepath.Join("testdata", "office_encoded_powershell_events.json"))
	if err != nil {
		t.Fatalf("load fixture events: %v", err)
	}

	rules, err := LoadRules(filepath.Join("testdata", "rules"))
	if err != nil {
		t.Fatalf("load fixture rules: %v", err)
	}

	results := NewEngine(rules).Evaluate(events)
	if len(results) != 1 {
		t.Fatalf("detection count = %d, want 1", len(results))
	}

	got := results[0]
	if got.RuleID != "SENT-EXEC-001" {
		t.Errorf("rule ID = %q, want %q", got.RuleID, "SENT-EXEC-001")
	}
	if got.Severity != "high" {
		t.Errorf("severity = %q, want %q", got.Severity, "high")
	}
	if got.EvidenceEventID != "evt-office-powershell-001" {
		t.Errorf("evidence event ID = %q, want %q", got.EvidenceEventID, "evt-office-powershell-001")
	}
	if got.HostID != "host-lab-win11-01" || got.TenantID != "tenant-lab" {
		t.Errorf("detection scope = tenant %q host %q, want tenant-lab/host-lab-win11-01", got.TenantID, got.HostID)
	}
	if len(got.MatchedConditions) != 4 {
		t.Errorf("matched conditions = %#v, want four explainable matches", got.MatchedConditions)
	}
	wantConditions := []string{
		"event_type=process_start",
		"parent.name=winword.exe,excel.exe",
		"process.name=powershell.exe",
		"process.command_line|contains=-enc,-encodedcommand",
	}
	if !reflect.DeepEqual(got.MatchedConditions, wantConditions) {
		t.Errorf("matched conditions = %#v, want deterministic %#v", got.MatchedConditions, wantConditions)
	}
}

func TestLoadRulesRejectsRuleWithoutConditions(t *testing.T) {
	dir := t.TempDir()
	rule := "id: SENT-BAD-001\nseverity: high\nmatch:\n  event_type: process_start\n"
	if err := os.WriteFile(filepath.Join(dir, "missing_conditions.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := LoadRules(dir)
	if err == nil || !strings.Contains(err.Error(), "conditions") {
		t.Fatalf("LoadRules() error = %v, want missing conditions validation error", err)
	}
}

func TestLoadRulesRejectsUnsupportedConditionOperator(t *testing.T) {
	dir := t.TempDir()
	rule := "name: Invalid operator\nid: SENT-BAD-002\nseverity: high\nmatch:\n  event_type: process_start\nconditions:\n  - process.command_line|equals: powershell.exe\n"
	if err := os.WriteFile(filepath.Join(dir, "invalid_operator.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := LoadRules(dir)
	if err == nil || !strings.Contains(err.Error(), "contains") {
		t.Fatalf("LoadRules() error = %v, want unsupported operator validation error", err)
	}
}

func TestLoadRulesRejectsUnsupportedEventField(t *testing.T) {
	dir := t.TempDir()
	rule := "name: Invalid field\nid: SENT-BAD-003\nseverity: high\nmatch:\n  event_type: process_start\nconditions:\n  - process.nonexistent|contains: value\n"
	if err := os.WriteFile(filepath.Join(dir, "invalid_field.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := LoadRules(dir)
	if err == nil || !strings.Contains(err.Error(), "unsupported event field") {
		t.Fatalf("LoadRules() error = %v, want unsupported event field validation error", err)
	}
}

func TestProcessStartSchemaDefinesVersionedScopedRawTelemetryContract(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "schemas", "event", "process_start.v1.json"))
	if err != nil {
		t.Fatalf("read process_start schema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("schema is not JSON: %v", err)
	}
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatal("schema must define properties")
	}
	for _, field := range []string{"schema_version", "event_id", "event_type", "timestamp", "host_id", "source", "raw", "process", "parent"} {
		if _, ok := properties[field]; !ok {
			t.Errorf("schema missing %q property", field)
		}
	}
	if got := properties["event_type"].(map[string]any)["const"]; got != "process_start" {
		t.Errorf("event_type const = %v, want process_start", got)
	}
	if got := properties["source"].(map[string]any)["type"]; got != "string" {
		t.Errorf("source type = %v, want string", got)
	}
	if got := properties["schema_version"].(map[string]any)["const"]; got != "1.0.0" {
		t.Errorf("schema_version const = %v, want 1.0.0", got)
	}
	required := schema["required"].([]any)
	for _, forbidden := range []string{"tenant_id", "parent"} {
		for _, field := range required {
			if field == forbidden {
				t.Errorf("ingestion schema must not require %q", forbidden)
			}
		}
	}
}
