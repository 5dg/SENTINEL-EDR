package api

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestEveryListIsAnArrayEvenWhenEmpty(t *testing.T) {
	server, host := serverWithHost(t, nameDetector("evil.exe"))
	get := func(path string) string {
		return strings.TrimSpace(perform(t, server, request(t, http.MethodGet, path, nil, testAnalystToken, ""), http.StatusOK).Body.String())
	}
	for _, path := range []string{"/api/v1/hosts/" + host.ID + "/events", "/api/v1/alerts", "/api/v1/investigations"} {
		if got := get(path); got != "[]" {
			t.Errorf("GET %s = %s, want []", path, got)
		}
	}

	ingestProcess(t, server, host, processSpec{3, "evil.exe", 2})
	investigation := onlyInvestigation(t, server)
	for _, path := range []string{"/api/v1/alerts", "/api/v1/investigations/" + investigation.ID} {
		if body := get(path); bytes.Contains([]byte(body), []byte("null")) {
			t.Errorf("GET %s contains null: %s", path, body)
		}
	}
	if body := get("/api/v1/investigations/" + investigation.ID); !strings.Contains(body, `"children":[]`) {
		t.Errorf("leaf process must have an empty children array: %s", body)
	}

	empty := newTestServer(NewMemoryRepository(), "bootstrap-secret")
	if got := strings.TrimSpace(perform(t, empty, request(t, http.MethodGet, "/api/v1/hosts", nil, testAnalystToken, ""), http.StatusOK).Body.String()); got != "[]" {
		t.Errorf("hosts = %s, want []", got)
	}
}

func TestSavedNilListsAreReturnedAsArrays(t *testing.T) {
	repo := NewMemoryRepository()
	if err := repo.CreateHost(Host{ID: "host-a", TenantID: "tenant-a", AgentToken: "agent-a"}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveAlert(Alert{ID: "alert", TenantID: "tenant-a", HostID: "host-a"}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveInvestigation(Investigation{ID: "inv", TenantID: "tenant-a", HostID: "host-a"}); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(repo, "bootstrap-secret")
	for _, path := range []string{"/api/v1/alerts", "/api/v1/investigations", "/api/v1/investigations/inv"} {
		body := perform(t, server, request(t, http.MethodGet, path, nil, testAnalystToken, ""), http.StatusOK).Body.String()
		if strings.Contains(body, "null") {
			t.Errorf("GET %s contains null: %s", path, body)
		}
	}
}

func TestUnknownRoutesReturnJSON(t *testing.T) {
	server := newTestServer(NewMemoryRepository(), "bootstrap-secret")
	for _, path := range []string{"/", "/api/v1/nothing", "/api/v1/hosts/missing", "/api/v1/hosts/missing/events", "/api/v1/investigations/missing"} {
		response := perform(t, server, request(t, http.MethodGet, path, nil, testAnalystToken, ""), http.StatusNotFound)
		if got := response.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("GET %s content type = %q", path, got)
		}
	}
}

func TestAlertCarriesRuleNameAndStableCreationTime(t *testing.T) {
	server, host := serverWithHost(t, nameDetector("evil.exe"))
	alerts := func() []Alert {
		var list []Alert
		decode(t, perform(t, server, request(t, http.MethodGet, "/api/v1/alerts", nil, testAnalystToken, ""), http.StatusOK), &list)
		return list
	}
	ingestProcess(t, server, host, processSpec{3, "evil.exe", 0})
	first := alerts()
	ingestProcess(t, server, host, processSpec{3, "evil.exe", 0})
	second := alerts()
	if len(first) != 1 || first[0].RuleName != "Test rule" || first[0].CreatedAt.IsZero() {
		t.Fatalf("alerts = %#v", first)
	}
	if len(second) != 1 || !second[0].CreatedAt.Equal(first[0].CreatedAt) {
		t.Fatalf("resubmitted event changed the alert: %#v", second)
	}
	if investigation := onlyInvestigation(t, server); !investigation.CreatedAt.Equal(first[0].CreatedAt) {
		t.Fatalf("investigation created_at = %v, alert created_at = %v", investigation.CreatedAt, first[0].CreatedAt)
	}
}
