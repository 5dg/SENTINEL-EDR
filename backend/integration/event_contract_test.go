package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/sentinel-edr/backend/api"
)

const contractHost = "host-contract"

func contractEvent() map[string]any {
	return map[string]any{
		"schema_version": "1.0.0", "event_id": "evt-contract", "event_type": "process_start",
		"timestamp": "2026-08-09T13:41:13.291Z", "host_id": contractHost, "source": "sentinel-agent/process",
		"process": map[string]any{"entity_id": "proc_4821_1786282873291", "pid": 4821, "start_time_unix_ms": 1786282873291, "name": "powershell.exe", "path": `C:\powershell.exe`, "command_line": "powershell.exe"},
		"parent":  map[string]any{"entity_id": "proc_3012_1786282800000", "pid": 3012, "start_time_unix_ms": 1786282800000, "name": "WINWORD.EXE"},
		"user":    map[string]any{"name": "lab-user"},
		"raw":     map[string]any{"nested": map[string]any{"value": nil}, "list": []any{1, "two"}},
	}
}

func set(path string, value any) func(map[string]any) {
	return func(event map[string]any) {
		target, field := locate(event, path)
		target[field] = value
	}
}

func remove(path string) func(map[string]any) {
	return func(event map[string]any) {
		target, field := locate(event, path)
		delete(target, field)
	}
}

func rename(path, name string) func(map[string]any) {
	return func(event map[string]any) {
		target, field := locate(event, path)
		target[name] = target[field]
		delete(target, field)
	}
}

func withStartTime(milliseconds int64, entityID string) func(map[string]any) {
	return func(event map[string]any) {
		set("process.start_time_unix_ms", milliseconds)(event)
		set("process.entity_id", entityID)(event)
	}
}

func withPID(pid int64, entityID string) func(map[string]any) {
	return func(event map[string]any) {
		set("process.pid", pid)(event)
		set("process.entity_id", entityID)(event)
	}
}

func locate(event map[string]any, path string) (map[string]any, string) {
	object, field, nested := strings.Cut(path, ".")
	if !nested {
		return event, path
	}
	return event[object].(map[string]any), field
}

func TestCollectorAndSchemaAgree(t *testing.T) {
	accepts := map[string]func(map[string]any){
		"complete event":           func(map[string]any) {},
		"without parent":           remove("parent"),
		"without user":             remove("user"),
		"without path":             remove("process.path"),
		"without command line":     remove("process.command_line"),
		"empty command line":       set("process.command_line", ""),
		"empty raw object":         set("raw", map[string]any{}),
		"without event ID":         remove("event_id"),
		"without host ID":          remove("host_id"),
		"offset timestamp":         set("timestamp", "2026-08-09T15:41:13+02:00"),
		"nanosecond timestamp":     set("timestamp", "2026-08-09T13:41:13.123456789Z"),
		"earliest timestamp":       set("timestamp", "1970-01-01T00:00:00Z"),
		"latest timestamp":         set("timestamp", "2999-12-31T23:59:59Z"),
		"leap day":                 set("timestamp", "2028-02-29T00:00:00Z"),
		"largest PID":              withPID(4294967295, "proc_4294967295_1786282873291"),
		"smallest PID and start":   func(e map[string]any) { withPID(1, "proc_1_1")(e); withStartTime(1, "proc_1_1")(e) },
		"largest start time":       withStartTime(9007199254740991, "proc_4821_9007199254740991"),
		"non-ASCII process name":   set("process.name", "प्रक्रिया.exe"),
		"source with inner spaces": set("source", "lab sensor"),
	}
	rejects := map[string]func(map[string]any){
		"missing schema version":       remove("schema_version"),
		"missing event type":           remove("event_type"),
		"missing timestamp":            remove("timestamp"),
		"missing source":               remove("source"),
		"missing raw":                  remove("raw"),
		"missing process":              remove("process"),
		"missing process name":         remove("process.name"),
		"missing PID":                  remove("process.pid"),
		"missing start time":           remove("process.start_time_unix_ms"),
		"missing entity ID":            remove("process.entity_id"),
		"missing parent name":          remove("parent.name"),
		"missing parent start time":    remove("parent.start_time_unix_ms"),
		"missing user name":            remove("user.name"),
		"other schema version":         set("schema_version", "1.0.1"),
		"other event type":             set("event_type", "process_stop"),
		"empty event ID":               set("event_id", ""),
		"blank event ID":               set("event_id", " \t"),
		"empty host ID":                set("host_id", ""),
		"numeric event ID":             set("event_id", 7),
		"blank source":                 set("source", "  "),
		"blank process name":           set("process.name", " "),
		"blank parent name":            set("parent.name", "\n"),
		"blank user name":              set("user.name", " "),
		"zero PID":                     withPID(0, "proc_0_1786282873291"),
		"negative PID":                 withPID(-1, "proc_-1_1786282873291"),
		"PID above 32 bits":            withPID(4294967296, "proc_4294967296_1786282873291"),
		"zero start time":              withStartTime(0, "proc_4821_0"),
		"start time above 2^53":        withStartTime(9007199254740992, "proc_4821_9007199254740992"),
		"fractional PID":               set("process.pid", 4821.5),
		"text PID":                     set("process.pid", "4821"),
		"malformed entity ID":          set("process.entity_id", "4821"),
		"zero-padded entity ID":        set("process.entity_id", "proc_04821_1786282873291"),
		"date without time":            set("timestamp", "2026-08-09"),
		"timestamp without zone":       set("timestamp", "2026-08-09T13:41:13"),
		"lowercase timestamp":          set("timestamp", "2026-08-09t13:41:13z"),
		"space-separated timestamp":    set("timestamp", "2026-08-09 13:41:13Z"),
		"impossible date":              set("timestamp", "2026-02-30T13:41:13Z"),
		"leap second":                  set("timestamp", "2016-12-31T23:59:60Z"),
		"hour out of range":            set("timestamp", "2026-08-09T24:00:00Z"),
		"offset out of range":          set("timestamp", "2026-08-09T13:41:13+24:00"),
		"comma fraction":               set("timestamp", "2026-08-09T13:41:13,5Z"),
		"timestamp before 1970":        set("timestamp", "1969-12-31T23:59:59Z"),
		"zero timestamp":               set("timestamp", "0001-01-01T00:00:00Z"),
		"timestamp after 2999":         set("timestamp", "3000-01-01T00:00:00Z"),
		"numeric timestamp":            set("timestamp", 1786282873291),
		"null raw":                     set("raw", nil),
		"array raw":                    set("raw", []any{}),
		"text raw":                     set("raw", "text"),
		"null parent":                  set("parent", nil),
		"null user":                    set("user", nil),
		"null path":                    set("process.path", nil),
		"null command line":            set("process.command_line", nil),
		"null event ID":                set("event_id", nil),
		"process as a list":            set("process", []any{}),
		"numeric command line":         set("process.command_line", 7),
		"tenant in the body":           set("tenant_id", "tenant-a"),
		"unknown process field":        set("process.sha256", "abc"),
		"unknown user field":           set("user.domain", "LAB"),
		"wrongly cased field":          rename("event_type", "Event_Type"),
		"wrongly cased process field":  rename("process.pid", "PID"),
		"wrongly cased optional field": rename("user", "User"),
	}
	schema := compileEventSchema(t)
	for verdict, cases := range map[bool]map[string]func(map[string]any){true: accepts, false: rejects} {
		for name, change := range cases {
			t.Run(name, func(t *testing.T) {
				event := contractEvent()
				change(event)
				if got := schemaAccepts(t, schema, event); got != verdict {
					t.Errorf("schema accepts = %v, want %v", got, verdict)
				}
				if got, reason := collectorAccepts(t, event); got != verdict {
					t.Errorf("collector accepts = %v, want %v: %s", got, verdict, reason)
				}
			})
		}
	}
}

func TestCollectorChecksWhatTheSchemaCannotExpress(t *testing.T) {
	schema := compileEventSchema(t)
	for name, change := range map[string]func(map[string]any){
		"entity ID of another process": set("process.entity_id", "proc_9999_1786282873291"),
		"entity ID of another parent":  set("parent.entity_id", "proc_3012_1786282800001"),
		"host ID of another host":      set("host_id", "host-other"),
		"PID written as a decimal":     set("process.pid", json.RawMessage("4821.0")),
	} {
		t.Run(name, func(t *testing.T) {
			event := contractEvent()
			change(event)
			if !schemaAccepts(t, schema, event) {
				t.Error("schema now expresses this check; move the case to TestCollectorAndSchemaAgree")
			}
			if accepted, _ := collectorAccepts(t, event); accepted {
				t.Error("collector accepted the event")
			}
		})
	}
}

func compileEventSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	file, err := os.Open(filepath.Join("..", "..", "schemas", "event", "process_start.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	document, err := jsonschema.UnmarshalJSON(file)
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("process_start.json", document); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("process_start.json")
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func schemaAccepts(t *testing.T, schema *jsonschema.Schema, event map[string]any) bool {
	t.Helper()
	instance, err := jsonschema.UnmarshalJSON(strings.NewReader(encode(t, event)))
	if err != nil {
		t.Fatal(err)
	}
	return schema.Validate(instance) == nil
}

func collectorAccepts(t *testing.T, event map[string]any) (bool, string) {
	t.Helper()
	repository := api.NewMemoryRepository()
	if err := repository.CreateHost(api.Host{ID: contractHost, TenantID: "tenant-a", AgentToken: "agent"}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/hosts/"+contractHost+"/events", strings.NewReader(encode(t, event)))
	request.Header.Set("Authorization", "Bearer agent")
	response := httptest.NewRecorder()
	api.NewServer(repository, "bootstrap").ServeHTTP(response, request)
	if response.Code != http.StatusCreated && response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d: %s", response.Code, response.Body)
	}
	return response.Code == http.StatusCreated, response.Body.String()
}

func encode(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
