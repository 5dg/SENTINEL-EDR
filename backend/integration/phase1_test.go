package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/sentinel-edr/backend/api"
	"github.com/sentinel-edr/backend/detectionadapter"
)

func TestOfficePowerShellTelemetryBecomesAlertAndInvestigation(t *testing.T) {
	detector, err := detectionadapter.New(filepath.Join("..", "..", "detection", "rules"))
	if err != nil {
		t.Fatal(err)
	}
	server := api.NewServer(api.NewMemoryRepository(), "bootstrap", api.WithDetector(detector), api.WithAnalystAccess("analyst-secret", "tenant-lab"))

	registration := call(t, server, http.MethodPost, "/api/v1/hosts/register", "bootstrap", "", map[string]any{
		"tenant_id": "tenant-lab", "hostname": "LAB-WIN11-01", "os": "windows", "agent_version": "0.1.0",
	}, http.StatusCreated)
	var host struct {
		ID         string `json:"id"`
		AgentToken string `json:"agent_token"`
	}
	decode(t, registration, &host)

	event := map[string]any{
		"event_id":       "evt-office-powershell-001",
		"host_id":        host.ID,
		"event_type":     "process_start",
		"timestamp":      "2026-08-09T13:41:13.291Z",
		"source":         "sentinel-agent/process",
		"schema_version": "1.0.0",
		"process":        map[string]any{"entity_id": "proc_4821_1786282873291", "pid": 4821, "start_time_unix_ms": 1786282873291, "name": "powershell.exe", "command_line": "powershell.exe -EncodedCommand AAA="},
		"parent":         map[string]any{"entity_id": "proc_3012_1786282800000", "pid": 3012, "start_time_unix_ms": 1786282800000, "name": "WINWORD.EXE"},
		"user":           map[string]any{"name": "lab-user"},
		"raw":            map[string]any{"provider": "integration-test"},
	}
	call(t, server, http.MethodPost, "/api/v1/hosts/"+host.ID+"/events", host.AgentToken, "", event, http.StatusCreated)

	alertsResponse := call(t, server, http.MethodGet, "/api/v1/alerts", "analyst-secret", "tenant-spoof", nil, http.StatusOK)
	var alerts []api.Alert
	decode(t, alertsResponse, &alerts)
	if len(alerts) != 1 || alerts[0].RuleID != "SENT-EXEC-001" || alerts[0].RuleName != "Office Spawns Suspicious PowerShell" || alerts[0].InvestigationID == "" {
		t.Fatalf("alerts = %#v", alerts)
	}

	investigationResponse := call(t, server, http.MethodGet, "/api/v1/investigations/"+alerts[0].InvestigationID, "analyst-secret", "tenant-spoof", nil, http.StatusOK)
	var investigation struct {
		Timeline    []api.Event       `json:"timeline"`
		ProcessTree []api.ProcessNode `json:"process_tree"`
	}
	decode(t, investigationResponse, &investigation)
	if len(investigation.Timeline) != 1 || investigation.Timeline[0].ID != "evt-office-powershell-001" {
		t.Fatalf("timeline = %#v", investigation.Timeline)
	}
	if len(investigation.ProcessTree) != 1 || investigation.ProcessTree[0].Process.Name != "WINWORD.EXE" || len(investigation.ProcessTree[0].Children) != 1 {
		t.Fatalf("process tree = %#v", investigation.ProcessTree)
	}
}

func call(t *testing.T, server http.Handler, method, path, bearer, tenant string, payload any, status int) *httptest.ResponseRecorder {
	t.Helper()
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	if tenant != "" {
		request.Header.Set("X-Tenant-ID", tenant)
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != status {
		t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.Code, status, response.Body.String())
	}
	return response
}

func decode(t *testing.T, response *httptest.ResponseRecorder, target any) {
	t.Helper()
	if err := json.NewDecoder(response.Body).Decode(target); err != nil {
		t.Fatal(err)
	}
}
