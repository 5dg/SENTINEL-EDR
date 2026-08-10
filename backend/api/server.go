// Package api exposes the Phase-1 Sentinel collector and investigation read API.
package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type Host struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	Hostname     string    `json:"hostname"`
	OS           string    `json:"os"`
	AgentVersion string    `json:"agent_version"`
	LastSeen     time.Time `json:"last_seen"`
	AgentToken   string    `json:"-"`
}
type Process struct {
	EntityID        string `json:"entity_id"`
	PID             int    `json:"pid"`
	StartTimeUnixMS int64  `json:"start_time_unix_ms"`
	Name            string `json:"name"`
	Path            string `json:"path,omitempty"`
	CommandLine     string `json:"command_line,omitempty"`
}
type User struct {
	Name string `json:"name"`
}
type Event struct {
	ID            string          `json:"id"`
	TenantID      string          `json:"tenant_id"`
	HostID        string          `json:"host_id"`
	EventType     string          `json:"event_type"`
	Timestamp     time.Time       `json:"timestamp"`
	Source        string          `json:"source"`
	SchemaVersion string          `json:"schema_version"`
	Process       Process         `json:"process"`
	Parent        *Process        `json:"parent,omitempty"`
	User          *User           `json:"user,omitempty"`
	Raw           json.RawMessage `json:"raw"`
}

type Repository interface {
	CreateHost(Host) error
	HostByToken(string) (Host, bool)
	Hosts(string) []Host
	Host(string, string) (Host, bool)
	SaveEvent(Event) (Event, error)
	Events(string, string) []Event
	SaveAlert(Alert) error
	Alerts(string) []Alert
	SaveInvestigation(Investigation) error
	Investigation(string, string) (Investigation, bool)
	Investigations(string) []Investigation
}
type MemoryRepository struct {
	mu             sync.RWMutex
	hosts          map[string]Host
	tokens         map[string]string
	events         map[string][]Event
	ids            map[string]Event
	alerts         map[string]Alert
	investigations map[string]Investigation
}

func NewMemoryRepository() *MemoryRepository {
	return &MemoryRepository{hosts: map[string]Host{}, tokens: map[string]string{}, events: map[string][]Event{}, ids: map[string]Event{}, alerts: map[string]Alert{}, investigations: map[string]Investigation{}}
}
func (r *MemoryRepository) CreateHost(host Host) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.hosts[host.ID]; exists {
		return errors.New("host already exists")
	}
	r.hosts[host.ID] = host
	r.tokens[tokenKey(host.AgentToken)] = host.ID
	return nil
}
func (r *MemoryRepository) HostByToken(token string) (Host, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.tokens[tokenKey(token)]
	if !ok {
		return Host{}, false
	}
	host, ok := r.hosts[id]
	return host, ok
}
func (r *MemoryRepository) Hosts(tenant string) []Host {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]Host, 0)
	for _, host := range r.hosts {
		if host.TenantID == tenant {
			host.AgentToken = ""
			result = append(result, host)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}
func (r *MemoryRepository) Host(tenant, id string) (Host, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	host, ok := r.hosts[id]
	return host, ok && host.TenantID == tenant
}
func (r *MemoryRepository) SaveEvent(event Event) (Event, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.ids[event.ID]; ok {
		if existing.HostID == event.HostID && existing.TenantID == event.TenantID {
			return existing, nil
		}
		return Event{}, errors.New("event ID belongs to a different host")
	}
	r.ids[event.ID] = event
	r.events[event.HostID] = append(r.events[event.HostID], event)
	host := r.hosts[event.HostID]
	host.LastSeen = time.Now().UTC()
	r.hosts[event.HostID] = host
	return event, nil
}
func (r *MemoryRepository) Events(tenant, hostID string) []Event {
	r.mu.RLock()
	defer r.mu.RUnlock()
	host, ok := r.hosts[hostID]
	if !ok || host.TenantID != tenant {
		return []Event{}
	}
	result := append([]Event(nil), r.events[hostID]...)
	sort.SliceStable(result, func(i, j int) bool { return result[i].Timestamp.Before(result[j].Timestamp) })
	return result
}

func tokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type Server struct {
	repo           Repository
	bootstrapToken string
	analystToken   string
	analystTenant  string
	detector       Detector
	mux            *http.ServeMux
}

type DetectionMatch struct {
	RuleID            string
	Severity          string
	MatchedConditions []string
}

type Detector interface {
	Evaluate(Event) []DetectionMatch
}

type ServerOption func(*Server)

func WithDetector(detector Detector) ServerOption {
	return func(server *Server) { server.detector = detector }
}

func WithAnalystAccess(token, tenantID string) ServerOption {
	return func(server *Server) {
		server.analystToken = token
		server.analystTenant = tenantID
	}
}

func NewServer(repo Repository, bootstrapToken string, options ...ServerOption) *Server {
	s := &Server{repo: repo, bootstrapToken: bootstrapToken, mux: http.NewServeMux()}
	for _, option := range options {
		option(s)
	}
	s.mux.HandleFunc("/api/v1/hosts/register", s.register)
	s.mux.HandleFunc("/api/v1/hosts", s.hosts)
	s.mux.HandleFunc("/api/v1/hosts/", s.hostDetail)
	s.mux.HandleFunc("/api/v1/alerts", s.alerts)
	s.mux.HandleFunc("/api/v1/investigations", s.investigations)
	s.mux.HandleFunc("/api/v1/investigations/", s.investigation)
	return s
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

type registerRequest struct {
	TenantID     string `json:"tenant_id"`
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	AgentVersion string `json:"agent_version"`
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w)
		return
	}
	if !s.authorizedBootstrap(r) {
		unauthorized(w)
		return
	}
	var input registerRequest
	if !decodeBody(w, r, &input) {
		return
	}
	if strings.TrimSpace(input.TenantID) == "" || strings.TrimSpace(input.Hostname) == "" || strings.TrimSpace(input.OS) == "" || strings.TrimSpace(input.AgentVersion) == "" {
		badRequest(w, "tenant_id, hostname, os, and agent_version are required")
		return
	}
	token, err := randomID("sat_")
	if err != nil {
		internal(w)
		return
	}
	host := Host{ID: stableID("host", input.TenantID, input.Hostname, input.OS, input.AgentVersion), TenantID: input.TenantID, Hostname: input.Hostname, OS: input.OS, AgentVersion: input.AgentVersion, LastSeen: time.Now().UTC(), AgentToken: token}
	if err := s.repo.CreateHost(host); err != nil {
		conflict(w, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Host
		AgentToken string `json:"agent_token"`
	}{host, token})
}
func (s *Server) hosts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	tenant, ok := s.authorizedAnalyst(r)
	if !ok {
		unauthorized(w)
		return
	}
	writeJSON(w, http.StatusOK, s.repo.Hosts(tenant))
}
func (s *Server) hostDetail(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/hosts/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "events" {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		s.ingest(w, r, parts[0])
		return
	}
	if r.Method == http.MethodGet {
		tenantID, ok := s.authorizedAnalyst(r)
		if !ok {
			unauthorized(w)
			return
		}
		if _, exists := s.repo.Host(tenantID, parts[0]); !exists {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, http.StatusOK, s.repo.Events(tenantID, parts[0]))
		return
	}
	methodNotAllowed(w)
}

type eventRequest struct {
	ID            string          `json:"event_id"`
	HostID        string          `json:"host_id"`
	EventType     string          `json:"event_type"`
	Timestamp     time.Time       `json:"timestamp"`
	Source        string          `json:"source"`
	SchemaVersion string          `json:"schema_version"`
	Process       Process         `json:"process"`
	Parent        *Process        `json:"parent,omitempty"`
	User          *User           `json:"user,omitempty"`
	Raw           json.RawMessage `json:"raw"`
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request, hostID string) {
	if !s.authorizedAgent(r, hostID) {
		unauthorized(w)
		return
	}
	var input eventRequest
	if !decodeBody(w, r, &input) {
		return
	}
	if input.HostID != "" && input.HostID != hostID {
		badRequest(w, "host_id must match the authenticated route host")
		return
	}
	if err := validateEvent(input); err != nil {
		badRequest(w, err.Error())
		return
	}
	id := input.ID
	if id == "" {
		id = stableID("evt", hostID, input.EventType, input.Timestamp.UTC().Format(time.RFC3339Nano), input.Process.EntityID, input.Process.Name, string(input.Raw))
	}
	host, _ := s.repo.HostByToken(bearer(r))
	event, err := s.repo.SaveEvent(Event{ID: id, TenantID: host.TenantID, HostID: hostID, EventType: input.EventType, Timestamp: input.Timestamp.UTC(), Source: input.Source, SchemaVersion: input.SchemaVersion, Process: input.Process, Parent: input.Parent, User: input.User, Raw: input.Raw})
	if err != nil {
		conflict(w, err.Error())
		return
	}
	if err := s.persistDetections(event); err != nil {
		internal(w)
		return
	}
	writeJSON(w, http.StatusCreated, event)
}

func (s *Server) persistDetections(event Event) error {
	if s.detector == nil {
		return nil
	}
	for _, match := range s.detector.Evaluate(event) {
		investigationID := stableID("inv", event.TenantID, event.HostID, match.RuleID, event.ID)
		alertID := stableID("alert", event.TenantID, event.HostID, match.RuleID, event.ID)
		investigation := Investigation{
			ID: investigationID, TenantID: event.TenantID, HostID: event.HostID,
			Severity: match.Severity, Status: "open", EvidenceEventIDs: []string{event.ID},
		}
		if err := s.repo.SaveInvestigation(investigation); err != nil && err.Error() != "investigation already exists" {
			return err
		}
		if err := s.repo.SaveAlert(Alert{
			ID: alertID, TenantID: event.TenantID, HostID: event.HostID,
			RuleID: match.RuleID, Severity: match.Severity,
			MatchedConditions: match.MatchedConditions, EvidenceEventIDs: []string{event.ID},
			InvestigationID: investigationID,
		}); err != nil {
			return err
		}
	}
	return nil
}
func validateEvent(e eventRequest) error {
	if e.EventType != "process_start" {
		return errors.New("event_type must be process_start")
	}
	if e.Timestamp.IsZero() {
		return errors.New("timestamp is required")
	}
	if strings.TrimSpace(e.Source) == "" {
		return errors.New("source is required")
	}
	if e.SchemaVersion != "1.0.0" {
		return errors.New("schema_version must be 1.0.0")
	}
	if err := validateProcessIdentity("process", e.Process); err != nil {
		return err
	}
	if e.Parent != nil {
		if err := validateProcessIdentity("parent", *e.Parent); err != nil {
			return err
		}
	}
	if e.User != nil && strings.TrimSpace(e.User.Name) == "" {
		return errors.New("user.name is required when user is present")
	}
	var raw map[string]any
	if len(e.Raw) == 0 || json.Unmarshal(e.Raw, &raw) != nil || raw == nil {
		return errors.New("raw must be a JSON object")
	}
	return nil
}
func validateProcessIdentity(field string, process Process) error {
	if strings.TrimSpace(process.Name) == "" || process.PID <= 0 || process.StartTimeUnixMS <= 0 {
		return errors.New(field + ".name, a positive " + field + ".pid, and a positive " + field + ".start_time_unix_ms are required")
	}
	want := fmt.Sprintf("proc_%d_%d", process.PID, process.StartTimeUnixMS)
	if process.EntityID != want {
		return fmt.Errorf("%s.entity_id must equal %q", field, want)
	}
	return nil
}
func (s *Server) authorizedBootstrap(r *http.Request) bool {
	return strings.TrimSpace(s.bootstrapToken) != "" && constantEqual(bearer(r), s.bootstrapToken)
}
func (s *Server) authorizedAgent(r *http.Request, hostID string) bool {
	host, ok := s.repo.HostByToken(bearer(r))
	return ok && host.ID == hostID
}
func (s *Server) authorizedAnalyst(r *http.Request) (string, bool) {
	if strings.TrimSpace(s.analystToken) == "" || strings.TrimSpace(s.analystTenant) == "" || !constantEqual(bearer(r), s.analystToken) {
		return "", false
	}
	return s.analystTenant, true
}
func bearer(r *http.Request) string {
	return strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
}
func constantEqual(a, b string) bool {
	return a != "" && b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
func randomID(prefix string) (string, error) {
	bytes := make([]byte, 24)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(bytes), nil
}
func stableID(prefix string, parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return prefix + "_" + hex.EncodeToString(sum[:16])
}
func decodeBody(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		badRequest(w, "invalid JSON request")
		return false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		badRequest(w, "request body must contain exactly one JSON object")
		return false
	}
	return true
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func badRequest(w http.ResponseWriter, message string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": message})
}
func unauthorized(w http.ResponseWriter) {
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
}
func conflict(w http.ResponseWriter, message string) {
	writeJSON(w, http.StatusConflict, map[string]string{"error": message})
}
func internal(w http.ResponseWriter) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
}
func methodNotAllowed(w http.ResponseWriter) {
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

type Alert struct {
	ID                string   `json:"id"`
	TenantID          string   `json:"tenant_id"`
	HostID            string   `json:"host_id"`
	RuleID            string   `json:"rule_id"`
	Severity          string   `json:"severity"`
	MatchedConditions []string `json:"matched_conditions"`
	EvidenceEventIDs  []string `json:"evidence_event_ids"`
	InvestigationID   string   `json:"investigation_id,omitempty"`
}
type Investigation struct {
	ID               string   `json:"id"`
	TenantID         string   `json:"tenant_id"`
	HostID           string   `json:"host_id"`
	Severity         string   `json:"severity"`
	Status           string   `json:"status"`
	EvidenceEventIDs []string `json:"evidence_event_ids"`
}
type ProcessNode struct {
	Process  Process        `json:"process"`
	Children []*ProcessNode `json:"children"`
}
type investigationView struct {
	Investigation
	Timeline    []Event        `json:"timeline"`
	ProcessTree []*ProcessNode `json:"process_tree"`
}

func (r *MemoryRepository) SaveInvestigation(investigation Investigation) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	host, ok := r.hosts[investigation.HostID]
	if !ok || host.TenantID != investigation.TenantID {
		return errors.New("investigation host is not in tenant")
	}
	if _, exists := r.investigations[investigation.ID]; exists {
		return errors.New("investigation already exists")
	}
	r.investigations[investigation.ID] = investigation
	return nil
}
func (r *MemoryRepository) SaveAlert(alert Alert) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	host, ok := r.hosts[alert.HostID]
	if !ok || host.TenantID != alert.TenantID {
		return errors.New("alert host is not in tenant")
	}
	r.alerts[alert.ID] = alert
	return nil
}
func (r *MemoryRepository) Alerts(tenant string) []Alert {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := []Alert{}
	for _, alert := range r.alerts {
		if alert.TenantID == tenant {
			result = append(result, alert)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}
func (r *MemoryRepository) Investigation(tenant, id string) (Investigation, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result, ok := r.investigations[id]
	return result, ok && result.TenantID == tenant
}
func (r *MemoryRepository) Investigations(tenant string) []Investigation {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := []Investigation{}
	for _, item := range r.investigations {
		if item.TenantID == tenant {
			result = append(result, item)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}
func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	tenantID, ok := s.authorizedAnalyst(r)
	if !ok {
		unauthorized(w)
		return
	}
	writeJSON(w, http.StatusOK, s.repo.Alerts(tenantID))
}
func (s *Server) investigations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	tenantID, ok := s.authorizedAnalyst(r)
	if !ok {
		unauthorized(w)
		return
	}
	writeJSON(w, http.StatusOK, s.repo.Investigations(tenantID))
}
func (s *Server) investigation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	tenantID, ok := s.authorizedAnalyst(r)
	if !ok {
		unauthorized(w)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/investigations/")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	item, found := s.repo.Investigation(tenantID, id)
	if !found {
		http.NotFound(w, r)
		return
	}
	events := s.repo.Events(tenantID, item.HostID)
	evidence := map[string]bool{}
	for _, id := range item.EvidenceEventIDs {
		evidence[id] = true
	}
	timeline := make([]Event, 0, len(evidence))
	for _, event := range events {
		if evidence[event.ID] {
			timeline = append(timeline, event)
		}
	}
	writeJSON(w, http.StatusOK, investigationView{Investigation: item, Timeline: timeline, ProcessTree: buildProcessTree(timeline)})
}
func buildProcessTree(events []Event) []*ProcessNode {
	nodes := map[string]*ProcessNode{}
	childIDs := map[string]bool{}
	for _, event := range events {
		if event.Process.EntityID == "" {
			continue
		}
		if _, ok := nodes[event.Process.EntityID]; !ok {
			nodes[event.Process.EntityID] = &ProcessNode{Process: event.Process}
		}
		if event.Parent != nil && event.Parent.EntityID != "" {
			parent, ok := nodes[event.Parent.EntityID]
			if !ok {
				parent = &ProcessNode{Process: *event.Parent}
				nodes[event.Parent.EntityID] = parent
			}
			already := false
			for _, child := range parent.Children {
				if child.Process.EntityID == event.Process.EntityID {
					already = true
				}
			}
			if !already {
				parent.Children = append(parent.Children, nodes[event.Process.EntityID])
			}
			childIDs[event.Process.EntityID] = true
		}
	}
	roots := []*ProcessNode{}
	for id, node := range nodes {
		if !childIDs[id] {
			roots = append(roots, node)
		}
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].Process.EntityID < roots[j].Process.EntityID })
	return roots
}
