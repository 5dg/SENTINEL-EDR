package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const testAnalystToken = "analyst-secret"

func newTestServer(repo Repository, bootstrapToken string, options ...ServerOption) *Server {
	options = append(options, WithAnalystAccess(testAnalystToken, "tenant-a"))
	return NewServer(repo, bootstrapToken, options...)
}

func TestRegisterHostAndIngestProcessEvent(t *testing.T) {
	server := newTestServer(NewMemoryRepository(), "bootstrap-secret")

	register := request(t, http.MethodPost, "/api/v1/hosts/register", map[string]any{
		"tenant_id": "tenant-a", "hostname": "lab-win11", "os": "windows", "agent_version": "0.1.0",
	}, "bootstrap-secret", "")
	registered := perform(t, server, register, http.StatusCreated)
	var host struct {
		ID         string `json:"id"`
		AgentToken string `json:"agent_token"`
	}
	decode(t, registered, &host)
	if host.ID == "" || host.AgentToken == "" {
		t.Fatalf("expected registered host and agent token: %#v", host)
	}

	payload := map[string]any{
		"host_id":    host.ID,
		"event_type": "process_start", "timestamp": "2026-08-09T13:41:13Z", "source": "sentinel-agent/process", "schema_version": "1.0.0",
		"process": map[string]any{"entity_id": "proc_4821_1786282873000", "pid": 4821, "start_time_unix_ms": 1786282873000, "name": "powershell.exe", "path": `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`, "command_line": "powershell.exe -NoProfile"},
		"parent":  map[string]any{"entity_id": "proc_3012_1786282800000", "pid": 3012, "start_time_unix_ms": 1786282800000, "name": "WINWORD.EXE"}, "user": map[string]any{"name": "lab-user"}, "raw": map[string]any{"provider": "test"},
	}
	ingest := request(t, http.MethodPost, "/api/v1/hosts/"+host.ID+"/events", payload, host.AgentToken, "")
	eventResponse := perform(t, server, ingest, http.StatusCreated)
	var event struct {
		ID     string `json:"id"`
		HostID string `json:"host_id"`
		User   *User  `json:"user"`
	}
	decode(t, eventResponse, &event)
	if event.ID == "" || event.HostID != host.ID || event.User == nil || event.User.Name != "lab-user" {
		t.Fatalf("unexpected event response: %#v", event)
	}
	malformedParent := map[string]any{
		"event_type": "process_start", "timestamp": "2026-08-09T13:41:14Z", "source": "sentinel-agent/process", "schema_version": "1.0.0",
		"process": map[string]any{"entity_id": "proc_4822_1786282874000", "pid": 4822, "start_time_unix_ms": 1786282874000, "name": "cmd.exe"},
		"parent":  map[string]any{"pid": 4821, "name": "powershell.exe"}, "raw": map[string]any{"provider": "test"},
	}
	perform(t, server, request(t, http.MethodPost, "/api/v1/hosts/"+host.ID+"/events", malformedParent, host.AgentToken, ""), http.StatusBadRequest)
	forgedIdentity := map[string]any{
		"event_type": "process_start", "timestamp": "2026-08-09T13:41:14Z", "source": "sentinel-agent/process", "schema_version": "1.0.0",
		"process": map[string]any{"entity_id": "proc_9999_1786282874000", "pid": 4822, "start_time_unix_ms": 1786282874000, "name": "cmd.exe"},
		"raw":     map[string]any{"provider": "test"},
	}
	perform(t, server, request(t, http.MethodPost, "/api/v1/hosts/"+host.ID+"/events", forgedIdentity, host.AgentToken, ""), http.StatusBadRequest)
	payload["schema_version"] = "2.0.0"
	unsupported := request(t, http.MethodPost, "/api/v1/hosts/"+host.ID+"/events", payload, host.AgentToken, "")
	perform(t, server, unsupported, http.StatusBadRequest)

	hosts := perform(t, server, request(t, http.MethodGet, "/api/v1/hosts", nil, testAnalystToken, "tenant-a"), http.StatusOK)
	var listedHosts []struct {
		ID string `json:"id"`
	}
	decode(t, hosts, &listedHosts)
	if len(listedHosts) != 1 || listedHosts[0].ID != host.ID {
		t.Fatalf("hosts = %#v", listedHosts)
	}

	events := perform(t, server, request(t, http.MethodGet, "/api/v1/hosts/"+host.ID+"/events", nil, testAnalystToken, "tenant-a"), http.StatusOK)
	var listedEvents []struct {
		ID string `json:"id"`
	}
	decode(t, events, &listedEvents)
	if len(listedEvents) != 1 || listedEvents[0].ID != event.ID {
		t.Fatalf("events = %#v", listedEvents)
	}
}

func TestReadAPIsRequireAnalystTokenAndDeriveTenantServerSide(t *testing.T) {
	repo := NewMemoryRepository()
	for _, host := range []Host{
		{ID: "host-a", TenantID: "tenant-a", Hostname: "a", OS: "windows", AgentVersion: "0.1", AgentToken: "agent-a"},
		{ID: "host-b", TenantID: "tenant-b", Hostname: "b", OS: "windows", AgentVersion: "0.1", AgentToken: "agent-b"},
	} {
		if err := repo.CreateHost(host); err != nil {
			t.Fatal(err)
		}
	}
	server := newTestServer(repo, "bootstrap-secret", WithAnalystAccess("analyst-secret", "tenant-a"))

	perform(t, server, request(t, http.MethodGet, "/api/v1/hosts", nil, "", "tenant-a"), http.StatusUnauthorized)
	perform(t, server, request(t, http.MethodGet, "/api/v1/hosts", nil, "wrong-secret", "tenant-a"), http.StatusUnauthorized)
	response := perform(t, server, request(t, http.MethodGet, "/api/v1/hosts", nil, "analyst-secret", "tenant-b"), http.StatusOK)
	var hosts []Host
	decode(t, response, &hosts)
	if len(hosts) != 1 || hosts[0].TenantID != "tenant-a" {
		t.Fatalf("hosts = %#v", hosts)
	}
}

func TestEmptyConfiguredCredentialsNeverAuthenticate(t *testing.T) {
	repo := NewMemoryRepository()
	server := NewServer(repo, "", WithAnalystAccess("", "tenant-a"))
	perform(t, server, request(t, http.MethodPost, "/api/v1/hosts/register", map[string]any{"tenant_id": "tenant-a", "hostname": "host-a", "os": "windows"}, "", ""), http.StatusUnauthorized)
	perform(t, server, request(t, http.MethodGet, "/api/v1/hosts", nil, "", "tenant-a"), http.StatusUnauthorized)
}

func request(t *testing.T, method, path string, payload any, bearer, tenant string) *http.Request {
	t.Helper()
	var body *bytes.Reader
	if payload == nil {
		body = bytes.NewReader(nil)
	} else {
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(encoded)
	}
	req := httptest.NewRequest(method, path, body)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if tenant != "" {
		req.Header.Set("X-Tenant-ID", tenant)
	}
	return req
}

func perform(t *testing.T, server http.Handler, req *http.Request, status int) *httptest.ResponseRecorder {
	t.Helper()
	result := httptest.NewRecorder()
	server.ServeHTTP(result, req)
	if result.Code != status {
		t.Fatalf("%s %s: expected status %d, got %d: %s", req.Method, req.URL, status, result.Code, result.Body.String())
	}
	return result
}
func TestInvestigationBuildsHostScopedTimelineAndProcessTree(t *testing.T) {
	repo := NewMemoryRepository()
	host := Host{ID: "host-a", TenantID: "tenant-a", Hostname: "lab", OS: "windows", AgentVersion: "0.1", AgentToken: "agent-a"}
	if err := repo.CreateHost(host); err != nil {
		t.Fatal(err)
	}
	for _, event := range []Event{
		{ID: "evt-child", TenantID: "tenant-a", HostID: host.ID, EventType: "process_start", Timestamp: mustTime(t, "2026-08-09T13:41:14Z"), Source: "agent", SchemaVersion: "1", Process: Process{EntityID: "child", PID: 2, Name: "powershell.exe"}, Parent: &Process{EntityID: "parent", PID: 1, Name: "WINWORD.EXE"}, Raw: json.RawMessage(`{"event":"child"}`)},
		{ID: "evt-parent", TenantID: "tenant-a", HostID: host.ID, EventType: "process_start", Timestamp: mustTime(t, "2026-08-09T13:41:13Z"), Source: "agent", SchemaVersion: "1", Process: Process{EntityID: "parent", PID: 1, Name: "WINWORD.EXE"}, Raw: json.RawMessage(`{"event":"parent"}`)},
	} {
		if _, err := repo.SaveEvent(event); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.SaveInvestigation(Investigation{ID: "inv-1", TenantID: "tenant-a", HostID: host.ID, Severity: "high", Status: "open", EvidenceEventIDs: []string{"evt-child", "evt-parent"}}); err != nil {
		t.Fatal(err)
	}

	server := newTestServer(repo, "bootstrap-secret")
	response := perform(t, server, request(t, http.MethodGet, "/api/v1/investigations/inv-1", nil, testAnalystToken, "tenant-a"), http.StatusOK)
	var investigation struct {
		Timeline    []Event       `json:"timeline"`
		ProcessTree []ProcessNode `json:"process_tree"`
	}
	decode(t, response, &investigation)
	if len(investigation.Timeline) != 2 || investigation.Timeline[0].ID != "evt-parent" {
		t.Fatalf("timeline = %#v", investigation.Timeline)
	}
	if len(investigation.ProcessTree) != 1 || investigation.ProcessTree[0].Process.EntityID != "parent" || len(investigation.ProcessTree[0].Children) != 1 || investigation.ProcessTree[0].Children[0].Process.EntityID != "child" {
		t.Fatalf("tree = %#v", investigation.ProcessTree)
	}
	perform(t, server, request(t, http.MethodGet, "/api/v1/investigations/inv-1", nil, "wrong-analyst", "tenant-b"), http.StatusUnauthorized)
	alerts := perform(t, server, request(t, http.MethodGet, "/api/v1/alerts", nil, testAnalystToken, "tenant-a"), http.StatusOK)
	var listedAlerts []Alert
	decode(t, alerts, &listedAlerts)
	if len(listedAlerts) != 0 {
		t.Fatalf("alerts = %#v", listedAlerts)
	}
}

func mustTime(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
func decode(t *testing.T, recorder *httptest.ResponseRecorder, target any) {
	t.Helper()
	if err := json.NewDecoder(recorder.Body).Decode(target); err != nil {
		t.Fatal(err)
	}
}
