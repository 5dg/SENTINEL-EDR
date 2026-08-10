package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

type officePowerShellDetector struct{}

func (officePowerShellDetector) Evaluate(event Event) []DetectionMatch {
	if event.Process.Name != "powershell.exe" || event.Parent == nil || event.Parent.Name != "WINWORD.EXE" {
		return nil
	}
	return []DetectionMatch{{
		RuleID:   "SENT-EXEC-001",
		Severity: "high",
		MatchedConditions: []string{
			"event_type=process_start",
			"process.name=powershell.exe",
			"parent.name=WINWORD.EXE",
		},
	}}
}

func TestIngestedDetectionCreatesAlertAndInvestigation(t *testing.T) {
	repo := NewMemoryRepository()
	server := newTestServer(repo, "bootstrap-secret", WithDetector(officePowerShellDetector{}))

	registered := perform(t, server, request(t, http.MethodPost, "/api/v1/hosts/register", map[string]any{
		"tenant_id": "tenant-a", "hostname": "lab-win11", "os": "windows", "agent_version": "0.1.0",
	}, "bootstrap-secret", ""), http.StatusCreated)
	var host struct {
		ID         string `json:"id"`
		AgentToken string `json:"agent_token"`
	}
	decode(t, registered, &host)

	payload := map[string]any{
		"event_id":       "evt-office-powershell",
		"event_type":     "process_start",
		"timestamp":      "2026-08-09T13:41:13Z",
		"source":         "sentinel-agent/process",
		"schema_version": "1.0.0",
		"process":        map[string]any{"entity_id": "proc_4821_1786282873000", "pid": 4821, "start_time_unix_ms": 1786282873000, "name": "powershell.exe", "command_line": "powershell.exe -EncodedCommand AAA="},
		"parent":         map[string]any{"entity_id": "proc_3012_1786282800000", "pid": 3012, "start_time_unix_ms": 1786282800000, "name": "WINWORD.EXE"},
		"raw":            map[string]any{"provider": "test"},
	}
	perform(t, server, request(t, http.MethodPost, "/api/v1/hosts/"+host.ID+"/events", payload, host.AgentToken, ""), http.StatusCreated)

	alertsResponse := perform(t, server, request(t, http.MethodGet, "/api/v1/alerts", nil, testAnalystToken, "tenant-a"), http.StatusOK)
	var alerts []Alert
	decode(t, alertsResponse, &alerts)
	if len(alerts) != 1 || alerts[0].RuleID != "SENT-EXEC-001" || alerts[0].EvidenceEventIDs[0] != "evt-office-powershell" {
		encoded, _ := json.Marshal(alerts)
		t.Fatalf("alerts = %s", encoded)
	}

	investigationsResponse := perform(t, server, request(t, http.MethodGet, "/api/v1/investigations", nil, testAnalystToken, "tenant-a"), http.StatusOK)
	var investigations []Investigation
	decode(t, investigationsResponse, &investigations)
	if len(investigations) != 1 || investigations[0].HostID != host.ID || investigations[0].Status != "open" {
		encoded, _ := json.Marshal(investigations)
		t.Fatalf("investigations = %s", encoded)
	}
	if alerts[0].InvestigationID != investigations[0].ID {
		t.Fatalf("alert investigation_id = %q, investigation id = %q", alerts[0].InvestigationID, investigations[0].ID)
	}
}
