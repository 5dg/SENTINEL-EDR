// Package api exposes the Phase-1 Sentinel collector and investigation read API.
package api

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	ReenrollHost(Host) (Host, bool)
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
func (r *MemoryRepository) ReenrollHost(host Host) (Host, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, exists := r.hosts[host.ID]
	if !exists {
		return Host{}, false
	}
	delete(r.tokens, tokenKey(existing.AgentToken))
	existing.AgentToken = host.AgentToken
	existing.AgentVersion = host.AgentVersion
	r.hosts[host.ID] = existing
	r.tokens[tokenKey(host.AgentToken)] = host.ID
	return existing, true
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
	result := append([]Event{}, r.events[hostID]...)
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
	RuleName          string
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
	s.mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { notFound(w) })
	return s
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

type registerRequest struct {
	TenantID     string `json:"tenant_id"`
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	AgentVersion string `json:"agent_version"`
	Reenroll     bool   `json:"reenroll"`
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
	host := Host{ID: hostID(input), TenantID: strings.TrimSpace(input.TenantID), Hostname: strings.TrimSpace(input.Hostname), OS: strings.TrimSpace(input.OS), AgentVersion: strings.TrimSpace(input.AgentVersion), LastSeen: time.Now().UTC(), AgentToken: token}
	if input.Reenroll {
		if renewed, exists := s.repo.ReenrollHost(host); exists {
			writeRegistration(w, http.StatusOK, renewed)
			return
		}
	}
	if err := s.repo.CreateHost(host); err != nil {
		conflict(w, err.Error()+`; send "reenroll": true to replace its agent token`)
		return
	}
	writeRegistration(w, http.StatusCreated, host)
}
func hostID(input registerRequest) string {
	return stableID("host", strings.TrimSpace(input.TenantID), strings.ToLower(strings.TrimSpace(input.Hostname)), strings.ToLower(strings.TrimSpace(input.OS)))
}
func writeRegistration(w http.ResponseWriter, status int, host Host) {
	writeJSON(w, status, struct {
		Host
		AgentToken string `json:"agent_token"`
	}{host, host.AgentToken})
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
		notFound(w)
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
			notFound(w)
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
	host, ok := s.authorizedAgent(r, hostID)
	if !ok {
		unauthorized(w)
		return
	}
	var body json.RawMessage
	if !decodeBody(w, r, &body) {
		return
	}
	if err := validateEventShape(body); err != nil {
		badRequest(w, err.Error())
		return
	}
	var input eventRequest
	if err := decodeStrict(bytes.NewReader(body), &input); err != nil {
		badRequest(w, "invalid JSON request")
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
	createdAt := time.Now().UTC()
	for _, match := range s.detector.Evaluate(event) {
		investigationID := stableID("inv", event.TenantID, event.HostID, match.RuleID, event.ID)
		alertID := stableID("alert", event.TenantID, event.HostID, match.RuleID, event.ID)
		investigation := Investigation{
			ID: investigationID, TenantID: event.TenantID, HostID: event.HostID,
			Severity: match.Severity, Status: "open", CreatedAt: createdAt, EvidenceEventIDs: []string{event.ID},
		}
		if err := s.repo.SaveInvestigation(investigation); err != nil && err.Error() != "investigation already exists" {
			return err
		}
		if err := s.repo.SaveAlert(Alert{
			ID: alertID, TenantID: event.TenantID, HostID: event.HostID,
			RuleID: match.RuleID, RuleName: match.RuleName, Severity: match.Severity, CreatedAt: createdAt,
			MatchedConditions: match.MatchedConditions, EvidenceEventIDs: []string{event.ID},
			InvestigationID: investigationID,
		}); err != nil {
			return err
		}
	}
	return nil
}
func (s *Server) authorizedBootstrap(r *http.Request) bool {
	return strings.TrimSpace(s.bootstrapToken) != "" && constantEqual(bearer(r), s.bootstrapToken)
}
func (s *Server) authorizedAgent(r *http.Request, hostID string) (Host, bool) {
	host, ok := s.repo.HostByToken(bearer(r))
	return host, ok && host.ID == hostID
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
	err := decodeStrict(http.MaxBytesReader(w, r.Body, 1<<20), target)
	if errors.Is(err, errTrailingData) {
		badRequest(w, err.Error())
		return false
	}
	if err != nil {
		badRequest(w, "invalid JSON request")
		return false
	}
	return true
}

var errTrailingData = errors.New("request body must contain exactly one JSON object")

func decodeStrict(body io.Reader, target any) error {
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errTrailingData
	}
	return nil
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
func notFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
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
	ID                string    `json:"id"`
	TenantID          string    `json:"tenant_id"`
	HostID            string    `json:"host_id"`
	RuleID            string    `json:"rule_id"`
	RuleName          string    `json:"rule_name"`
	Severity          string    `json:"severity"`
	CreatedAt         time.Time `json:"created_at"`
	MatchedConditions []string  `json:"matched_conditions"`
	EvidenceEventIDs  []string  `json:"evidence_event_ids"`
	InvestigationID   string    `json:"investigation_id,omitempty"`
}
type Investigation struct {
	ID               string    `json:"id"`
	TenantID         string    `json:"tenant_id"`
	HostID           string    `json:"host_id"`
	Severity         string    `json:"severity"`
	Status           string    `json:"status"`
	CreatedAt        time.Time `json:"created_at"`
	EvidenceEventIDs []string  `json:"evidence_event_ids"`
}
type investigationView struct {
	Investigation
	Timeline    []TimelineEvent    `json:"timeline"`
	ProcessTree []*ProcessNode     `json:"process_tree"`
	Context     InvestigationScope `json:"context"`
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
	investigation.EvidenceEventIDs = append([]string{}, investigation.EvidenceEventIDs...)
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
	if _, exists := r.alerts[alert.ID]; exists {
		return nil
	}
	alert.MatchedConditions = append([]string{}, alert.MatchedConditions...)
	alert.EvidenceEventIDs = append([]string{}, alert.EvidenceEventIDs...)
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
		notFound(w)
		return
	}
	item, found := s.repo.Investigation(tenantID, id)
	if !found {
		notFound(w)
		return
	}
	timeline, processTree, scope := buildInvestigationContext(s.repo.Events(tenantID, item.HostID), item.EvidenceEventIDs)
	writeJSON(w, http.StatusOK, investigationView{Investigation: item, Timeline: timeline, ProcessTree: processTree, Context: scope})
}
