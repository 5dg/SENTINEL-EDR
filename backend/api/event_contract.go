package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	maxPID             int64 = 1<<32 - 1
	maxStartTimeUnixMS int64 = 1<<53 - 1
)

var timestampPattern = regexp.MustCompile(`^(19[7-9][0-9]|2[0-9]{3})-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func validateEventShape(body json.RawMessage) error {
	event, err := objectFields("event", body, "event_id", "host_id", "event_type", "timestamp", "source", "schema_version", "process", "parent", "user", "raw")
	if err != nil {
		return err
	}
	for _, field := range []string{"event_id", "host_id"} {
		var text string
		if value, present := event[field]; present && (json.Unmarshal(value, &text) != nil || strings.TrimSpace(text) == "") {
			return errors.New(field + " must be a non-empty string when present")
		}
	}
	var timestamp string
	if json.Unmarshal(event["timestamp"], &timestamp) != nil || !timestampPattern.MatchString(timestamp) {
		return errors.New("timestamp must be an RFC 3339 time between 1970 and 2999")
	}
	for _, field := range []string{"process", "parent"} {
		if value, present := event[field]; present {
			if _, err := objectFields(field, value, "entity_id", "pid", "start_time_unix_ms", "name", "path", "command_line"); err != nil {
				return err
			}
		}
	}
	if value, present := event["user"]; present {
		if _, err := objectFields("user", value, "name"); err != nil {
			return err
		}
	}
	return nil
}

func objectFields(name string, value json.RawMessage, allowed ...string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(value, &fields); err != nil || fields == nil {
		return nil, errors.New(name + " must be a JSON object")
	}
	for field, value := range fields {
		if !slices.Contains(allowed, field) {
			return nil, fmt.Errorf("%s has unknown field %q", name, field)
		}
		if string(value) == "null" {
			return nil, fmt.Errorf("%s.%s must not be null", name, field)
		}
	}
	return fields, nil
}

func validateEvent(e eventRequest) error {
	if e.EventType != "process_start" {
		return errors.New("event_type must be process_start")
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
	if int64(process.PID) > maxPID || process.StartTimeUnixMS > maxStartTimeUnixMS {
		return errors.New(field + ".pid or " + field + ".start_time_unix_ms is out of range")
	}
	want := fmt.Sprintf("proc_%d_%d", process.PID, process.StartTimeUnixMS)
	if process.EntityID != want {
		return fmt.Errorf("%s.entity_id must equal %q", field, want)
	}
	return nil
}
