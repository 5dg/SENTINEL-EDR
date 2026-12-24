// Package detection evaluates declarative rules against normalized Sentinel events.
package detection

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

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
	Name        string           `yaml:"name"`
	ID          string           `yaml:"id"`
	Description string           `yaml:"description"`
	Tags        []string         `yaml:"tags"`
	Severity    string           `yaml:"severity"`
	Match       map[string]any   `yaml:"match"`
	Conditions  []map[string]any `yaml:"conditions"`
}

type Detection struct {
	RuleID            string   `json:"rule_id"`
	RuleName          string   `json:"rule_name"`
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
	var paths []string
	for _, pattern := range []string{"*.yaml", "*.yml"} {
		found, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return nil, fmt.Errorf("find rules: %w", err)
		}
		paths = append(paths, found...)
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no YAML rules in %s", dir)
	}
	sort.Strings(paths)
	rules := make([]Rule, 0, len(paths))
	pathByID := map[string]string{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read rule %s: %w", path, err)
		}
		rule, err := decodeRule(data)
		if err != nil {
			return nil, fmt.Errorf("decode rule %s: %w", path, err)
		}
		if err := validateRule(rule); err != nil {
			return nil, fmt.Errorf("invalid rule %s: %w", path, err)
		}
		id := strings.ToLower(rule.ID)
		if earlier, exists := pathByID[id]; exists {
			return nil, fmt.Errorf("duplicate rule ID %q in %s and %s", rule.ID, earlier, path)
		}
		pathByID[id] = path
		rules = append(rules, rule)
	}
	return rules, nil
}

func decodeRule(data []byte) (Rule, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var rule Rule
	if err := decoder.Decode(&rule); err != nil {
		return Rule{}, err
	}
	if err := decoder.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return Rule{}, errors.New("a file must contain exactly one rule")
	}
	return rule, nil
}

type operator struct {
	validate func(field, option string) error
	match    func(actual, option string) (string, bool)
}

var operators = map[string]operator{
	"contains": {
		validate: func(string, string) error { return nil },
		match: func(actual, option string) (string, bool) {
			return option, strings.Contains(strings.ToLower(actual), strings.ToLower(option))
		},
	},
	"contains_word": {
		validate: func(_, option string) error {
			first, _ := utf8.DecodeRuneInString(option)
			last, _ := utf8.DecodeLastRuneInString(option)
			if !isWordRune(first) || !isWordRune(last) || strings.ContainsFunc(option, unicode.IsSpace) {
				return fmt.Errorf("contains_word value %q must be a single word", option)
			}
			return nil
		},
		match: func(actual, option string) (string, bool) {
			return option, containsWord(strings.ToLower(actual), strings.ToLower(option))
		},
	},
	"powershell_parameter": {
		validate: func(field, option string) error {
			if field != "process.command_line" {
				return errors.New("powershell_parameter only applies to process.command_line")
			}
			if !isPowerShellParameter(option) {
				return fmt.Errorf("unknown PowerShell parameter %q; use its full documented name", option)
			}
			return nil
		},
		match: func(actual, option string) (string, bool) {
			written, found := powershellHostParameters(actual)[option]
			return fmt.Sprintf("%s (written as %q)", option, written), found
		},
	},
}

func isSupportedField(field string) bool {
	_, supported := eventFields(Event{})[field]
	return supported
}

func validateRule(rule Rule) error {
	if strings.TrimSpace(rule.ID) == "" || strings.TrimSpace(rule.Name) == "" || rule.Severity == "" || len(rule.Match) == 0 || len(rule.Conditions) == 0 {
		return fmt.Errorf("name, id, severity, match, and conditions are required")
	}
	switch rule.Severity {
	case "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("severity %q must be low, medium, high, or critical", rule.Severity)
	}
	matchFields, err := flatten(rule.Match, "")
	if err != nil {
		return err
	}
	for field, value := range matchFields {
		if !isSupportedField(field) {
			return fmt.Errorf("unsupported event field %q", field)
		}
		if _, err := stringsFor(value); err != nil {
			return fmt.Errorf("match %s: %w", field, err)
		}
	}
	for _, condition := range rule.Conditions {
		if err := validateCondition(condition, true); err != nil {
			return err
		}
	}
	return nil
}

func validateCondition(condition map[string]any, allowAny bool) error {
	if len(condition) != 1 {
		return fmt.Errorf("each condition must contain exactly one expression")
	}
	for expression, value := range condition {
		if expression == "any" {
			alternatives := conditionList(value)
			if !allowAny || len(alternatives) == 0 {
				return errors.New("any must be a non-empty, non-nested list of conditions")
			}
			for _, alternative := range alternatives {
				if err := validateCondition(alternative, false); err != nil {
					return fmt.Errorf("any: %w", err)
				}
			}
			continue
		}
		field, name, _ := strings.Cut(expression, "|")
		operator, known := operators[name]
		if field == "" || !known {
			return fmt.Errorf("condition %q must be field|operator with one of the operators contains, contains_word, powershell_parameter", expression)
		}
		if !isSupportedField(field) {
			return fmt.Errorf("unsupported event field %q", field)
		}
		options, err := stringsFor(value)
		if err != nil {
			return fmt.Errorf("condition %s: %w", expression, err)
		}
		for _, option := range options {
			if err := operator.validate(field, option); err != nil {
				return err
			}
		}
	}
	return nil
}

func conditionList(value any) []map[string]any {
	items, _ := value.([]any)
	conditions := make([]map[string]any, 0, len(items))
	for _, item := range items {
		condition, ok := item.(map[string]any)
		if !ok {
			return nil
		}
		conditions = append(conditions, condition)
	}
	return conditions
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
				RuleID: rule.ID, RuleName: rule.Name, Severity: rule.Severity, TenantID: event.TenantID, HostID: event.HostID,
				MatchedConditions: matched, EvidenceEventID: event.EventID,
			})
		}
	}
	return detections
}

func matchRule(rule Rule, event Event) []string {
	fields := eventFields(event)
	matched := make([]string, 0, len(rule.Match)+len(rule.Conditions))
	matchFields, err := flatten(rule.Match, "")
	if err != nil {
		return nil
	}
	paths := make([]string, 0, len(matchFields))
	for path := range matchFields {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		options := matchingOptions(matchFields[path], func(option string) (string, bool) {
			return option, strings.EqualFold(fields[path], option)
		})
		if len(options) == 0 {
			return nil
		}
		matched = append(matched, path+"="+strings.Join(options, ","))
	}
	for _, condition := range rule.Conditions {
		satisfied := matchCondition(condition, fields)
		if len(satisfied) == 0 {
			return nil
		}
		matched = append(matched, satisfied...)
	}
	return matched
}

func matchCondition(condition map[string]any, fields map[string]string) []string {
	var matched []string
	for expression, value := range condition {
		if expression == "any" {
			for _, alternative := range conditionList(value) {
				matched = append(matched, matchCondition(alternative, fields)...)
			}
			continue
		}
		field, name, _ := strings.Cut(expression, "|")
		operator, known := operators[name]
		if !known {
			return nil
		}
		options := matchingOptions(value, func(option string) (string, bool) {
			return operator.match(fields[field], option)
		})
		if len(options) > 0 {
			matched = append(matched, expression+"="+strings.Join(options, ","))
		}
	}
	return matched
}

func matchingOptions(value any, match func(string) (string, bool)) []string {
	options, err := stringsFor(value)
	if err != nil {
		return nil
	}
	var matched []string
	for _, option := range options {
		if description, ok := match(option); ok {
			matched = append(matched, description)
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

func flatten(value map[string]any, prefix string) (map[string]any, error) {
	out := map[string]any{}
	for key, item := range value {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		entries := map[string]any{path: item}
		if nested, ok := item.(map[string]any); ok {
			var err error
			if entries, err = flatten(nested, path); err != nil {
				return nil, err
			}
		}
		for entryPath, entry := range entries {
			if _, exists := out[entryPath]; exists {
				return nil, fmt.Errorf("match field %q is defined twice", entryPath)
			}
			out[entryPath] = entry
		}
	}
	return out, nil
}

func containsWord(actual, word string) bool {
	for offset := 0; ; {
		index := strings.Index(actual[offset:], word)
		if index < 0 {
			return false
		}
		start, end := offset+index, offset+index+len(word)
		before, _ := utf8.DecodeLastRuneInString(actual[:start])
		after, _ := utf8.DecodeRuneInString(actual[end:])
		if !isWordRune(before) && !isWordRune(after) {
			return true
		}
		offset = end
	}
}

func isWordRune(r rune) bool {
	return r != utf8.RuneError && (r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r))
}

func stringsFor(value any) ([]string, error) {
	items, isList := value.([]any)
	if !isList {
		items = []any{value}
	}
	options := make([]string, 0, len(items))
	for _, item := range items {
		option, isString := item.(string)
		if !isString || strings.TrimSpace(option) == "" {
			return nil, errors.New("value must be a non-empty string or a list of non-empty strings")
		}
		options = append(options, option)
	}
	if len(options) == 0 {
		return nil, errors.New("value must be a non-empty string or a list of non-empty strings")
	}
	return options, nil
}
