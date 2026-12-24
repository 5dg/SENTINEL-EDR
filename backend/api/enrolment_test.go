package api

import (
	"net/http"
	"testing"
)

type registeredHost struct {
	ID           string `json:"id"`
	Hostname     string `json:"hostname"`
	AgentVersion string `json:"agent_version"`
	AgentToken   string `json:"agent_token"`
}

func registerHost(t *testing.T, server *Server, hostname, version string, reenroll bool, status int) registeredHost {
	t.Helper()
	body := map[string]any{"tenant_id": "tenant-a", "hostname": hostname, "os": "windows", "agent_version": version}
	if reenroll {
		body["reenroll"] = true
	}
	var host registeredHost
	response := perform(t, server, request(t, http.MethodPost, "/api/v1/hosts/register", body, "bootstrap-secret", ""), status)
	if status < 300 {
		decode(t, response, &host)
	}
	return host
}

func TestReenrolmentRotatesTheTokenAndKeepsHistory(t *testing.T) {
	server, original := serverWithHost(t, nameDetector("evil.exe"))
	ingestProcess(t, server, original, processSpec{3, "evil.exe", 0})

	registerHost(t, server, "lab", "0.2.0", false, http.StatusConflict)
	ingestProcess(t, server, original, processSpec{4, "still-accepted.exe", 3})

	renewed := registerHost(t, server, "lab", "0.2.0", true, http.StatusOK)
	if renewed.ID != original.ID || renewed.AgentToken == "" || renewed.AgentToken == original.AgentToken || renewed.AgentVersion != "0.2.0" {
		t.Fatalf("renewed = %#v, original = %#v", renewed, original)
	}
	rejected := map[string]any{}
	perform(t, server, request(t, http.MethodPost, "/api/v1/hosts/"+original.ID+"/events", rejected, original.AgentToken, ""), http.StatusUnauthorized)
	ingestProcess(t, server, renewed, processSpec{5, "after-renewal.exe", 3})

	var events []Event
	decode(t, perform(t, server, request(t, http.MethodGet, "/api/v1/hosts/"+original.ID+"/events", nil, testAnalystToken, ""), http.StatusOK), &events)
	if len(events) != 3 || len(onlyInvestigation(t, server).Timeline) != 3 {
		t.Fatalf("events = %#v", events)
	}
	var hosts []Host
	decode(t, perform(t, server, request(t, http.MethodGet, "/api/v1/hosts", nil, testAnalystToken, ""), http.StatusOK), &hosts)
	if len(hosts) != 1 || hosts[0].AgentVersion != "0.2.0" {
		t.Fatalf("hosts = %#v", hosts)
	}
}

func TestReenrolmentRequiresTheBootstrapToken(t *testing.T) {
	server, host := serverWithHost(t, nameDetector("evil.exe"))
	body := map[string]any{"tenant_id": "tenant-a", "hostname": "lab", "os": "windows", "agent_version": "0.1.0", "reenroll": true}
	for _, token := range []string{"", "wrong", host.AgentToken, testAnalystToken} {
		perform(t, server, request(t, http.MethodPost, "/api/v1/hosts/register", body, token, ""), http.StatusUnauthorized)
	}
	ingestProcess(t, server, host, processSpec{3, "still-accepted.exe", 0})
}

func TestReenrolmentOfAnUnknownHostRegistersIt(t *testing.T) {
	server := newTestServer(NewMemoryRepository(), "bootstrap-secret")
	host := registerHost(t, server, "lab", "0.1.0", true, http.StatusCreated)
	ingestProcess(t, server, host, processSpec{3, "accepted.exe", 0})
}

func TestReenrolmentLeavesOtherHostsAlone(t *testing.T) {
	server, first := serverWithHost(t, nameDetector("evil.exe"))
	second := registerHost(t, server, "other", "0.1.0", false, http.StatusCreated)
	registerHost(t, server, "lab", "0.1.0", true, http.StatusOK)
	ingestProcess(t, server, second, processSpec{3, "accepted.exe", 0})
	if first.ID == second.ID {
		t.Fatal("different hostnames must be different hosts")
	}
}

func TestHostIdentityIgnoresAgentVersionAndHostnameCase(t *testing.T) {
	server, original := serverWithHost(t, nameDetector("evil.exe"))
	registerHost(t, server, "LAB", "0.2.0", false, http.StatusConflict)
	if renewed := registerHost(t, server, " Lab ", "0.3.0", true, http.StatusOK); renewed.ID != original.ID {
		t.Fatalf("renewed ID = %q, want %q", renewed.ID, original.ID)
	}
}
