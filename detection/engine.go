// Package detection evaluates declarative rules against normalized Sentinel events.
package detection

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Event struct {
	SchemaVersion string          `json:"schema_version"`
	EventID       string          `json:"event_id"`
	EventType     string          `json:"event_type"`
	Timestamp     string          `json:"timestamp"`
	TenantID      string          `json:"tenant_id"`
	HostID        string          `json:"host_id"`
	Source        string          `json:"source"`
	Raw           json.RawMessage `json:"raw"`
	Process       Process         `json:"process"`
	Parent        Process         `json:"parent"`
	User          User            `json:"user"`
}

type Process struct {
	EntityID    string `json:"entity_id"`
	PID         int    `json:"pid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	CommandLine string `json:"command_line"`
}

type User struct {
	Name string `json:"name"`
}

type Rule struct {
	Name       string           `yaml:"name"`
	ID         string           `yaml:"id"`
	Severity   string           `yaml:"severity"`
	Match      map[string]any   `yaml:"match"`
	Conditions []map[string]any `yaml:"conditions"`
}

type Detection struct {
	RuleID            string   `json:"rule_id"`
	Severity          string   `json:"severity"`
	TenantID          string   `json:"tenant_id"`
	HostID            string   `json:"host_id"`
	MatchedConditions []string `json:"matched_conditions"`
	EvidenceEventID   string   `json:"evidence_event_id"`
}

type Engine struct{ rules []Rule }

func NewEngine(rules []Rule) Engine { return Engine{rules: rules} }

func LoadEvents(path string) ([]Event, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read events: %w", err)
	}
	var events []Event
	if err := json.Unmarshal(data, &events); err != nil {
		return nil, fmt.Errorf("decode events: %w", err)
	}
	return events, nil
}

func LoadRules(dir string) ([]Rule, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, fmt.Errorf("find rules: %w", err)
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no YAML rules in %s", dir)
	}
	rules := make([]Rule, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read rule %s: %w", path, err)
		}
		var rule Rule
		if err := yaml.Unmarshal(data, &rule); err != nil {
			return nil, fmt.Errorf("decode rule %s: %w", path, err)
		}
		if err := validateRule(rule); err != nil {
			return nil, fmt.Errorf("invalid rule %s: %w", path, err)
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func validateRule(rule Rule) error {
	if rule.ID == "" || rule.Name == "" || rule.Severity == "" || len(rule.Match) == 0 || len(rule.Conditions) == 0 {
		return fmt.Errorf("name, id, severity, match, and conditions are required")
	}
	supportedFields := map[string]bool{
		"event_type": true, "process.name": true,
		"process.command_line": true, "parent.name": true,
	}
	for field := range flatten(rule.Match, "") {
		if !supportedFields[field] {
			return fmt.Errorf("unsupported event field %q", field)
		}
	}
	for _, condition := range rule.Conditions {
		if len(condition) != 1 {
			return fmt.Errorf("each condition must contain exactly one expression")
		}
		for expression, value := range condition {
			parts := strings.SplitN(expression, "|", 2)
			if len(parts) != 2 || parts[0] == "" || parts[1] != "contains" || len(stringsFor(value)) == 0 {
				return fmt.Errorf("conditions must use a non-empty field|contains expression")
			}
			if !supportedFields[parts[0]] {
				return fmt.Errorf("unsupported event field %q", parts[0])
			}
		}
	}
	return nil
}

func (e Engine) Evaluate(events []Event) []Detection {
	var detections []Detection
	for _, event := range events {
		for _, rule := range e.rules {
			matched := matchRule(rule, event)
			if matched == nil {
				continue
			}
			detections = append(detections, Detection{
				RuleID: rule.ID, Severity: rule.Severity, TenantID: event.TenantID, HostID: event.HostID,
				MatchedConditions: matched, EvidenceEventID: event.EventID,
			})
		}
	}
	return detections
}

func matchRule(rule Rule, event Event) []string {
	fields := eventFields(event)
	matched := make([]string, 0, len(rule.Match)+len(rule.Conditions))
	matchFields := flatten(rule.Match, "")
	paths := make([]string, 0, len(matchFields))
	for path := range matchFields {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		wanted := matchFields[path]
		if !equals(fields[path], wanted) {
			return nil
		}
		matched = append(matched, path+"="+stringify(wanted))
	}
	for _, condition := range rule.Conditions {
		if len(condition) != 1 {
			return nil
		}
		for expression, wanted := range condition {
			parts := strings.SplitN(expression, "|", 2)
			if len(parts) != 2 || parts[1] != "contains" || !contains(fields[parts[0]], wanted) {
				return nil
			}
			matched = append(matched, expression+"="+stringify(wanted))
		}
	}
	return matched
}

func eventFields(event Event) map[string]string {
	return map[string]string{
		"event_type": event.EventType, "process.name": event.Process.Name,
		"process.command_line": event.Process.CommandLine, "parent.name": event.Parent.Name,
	}
}

func flatten(value map[string]any, prefix string) map[string]any {
	out := map[string]any{}
	for key, item := range value {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if nested, ok := item.(map[string]any); ok {
			for nestedPath, nestedItem := range flatten(nested, path) {
				out[nestedPath] = nestedItem
			}
		} else {
			out[path] = item
		}
	}
	return out
}

func equals(actual string, wanted any) bool {
	for _, option := range stringsFor(wanted) {
		if strings.EqualFold(actual, option) {
			return true
		}
	}
	return false
}

func contains(actual string, wanted any) bool {
	actual = strings.ToLower(actual)
	for _, option := range stringsFor(wanted) {
		if strings.Contains(actual, strings.ToLower(option)) {
			return true
		}
	}
	return false
}

func stringsFor(value any) []string {
	switch v := value.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			out = append(out, stringsFor(item)...)
		}
		return out
	case []string:
		return v
	default:
		return nil
	}
}

func stringify(value any) string { return strings.Join(stringsFor(value), ",") }
