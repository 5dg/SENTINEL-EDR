use sentinel_agent::event::{ProcessObservation, ProcessStartEvent, StartTimeSource};

#[test]
fn process_observation_normalizes_to_versioned_event_with_lineage() {
    let observation = ProcessObservation {
        pid: 4821,
        parent_pid: Some(3012),
        parent_started_at_unix_ms: Some(1_786_283_270_000),
        parent_start_time_source: Some(StartTimeSource::OperatingSystem),
        name: "powershell.exe".into(),
        executable_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()),
        command_line: Some("powershell.exe -EncodedCommand ZQBjAGgAbwA=".into()),
        parent_name: Some("WINWORD.EXE".into()),
        username: Some("lab-user".into()),
        started_at_unix_ms: 1_786_283_273_291,
        start_time_source: StartTimeSource::OperatingSystem,
    };

    let event = ProcessStartEvent::from_observation("host_6f218", observation).unwrap();

    assert_eq!(event.schema_version, "1.0.0");
    assert_eq!(event.event_type, "process_start");
    assert_eq!(event.host_id, "host_6f218");
    assert_eq!(event.source, "sentinel-agent/process");
    assert_eq!(event.raw["pid"], 4821);
    assert_eq!(event.process.pid, 4821);
    assert_eq!(event.process.start_time_unix_ms, 1_786_283_273_291);
    assert_eq!(event.process.name, "powershell.exe");
    assert!(event.process.command_line.contains("-EncodedCommand"));
    assert_eq!(event.parent.as_ref().unwrap().pid, 3012);
    assert_eq!(
        event.parent.as_ref().unwrap().start_time_unix_ms,
        1_786_283_270_000
    );
    assert_eq!(
        event.parent.as_ref().unwrap().entity_id,
        "proc_3012_1786283270000"
    );
    assert_eq!(event.parent.as_ref().unwrap().name, "WINWORD.EXE");
    assert_eq!(event.user.as_ref().unwrap().name, "lab-user");
    assert!(event.event_id.starts_with("evt_"));
    assert!(event.process.entity_id.starts_with("proc_"));
}

fn guarded_process() -> ProcessObservation {
    ProcessObservation {
        pid: 4821,
        parent_pid: Some(3012),
        parent_started_at_unix_ms: Some(1_786_283_270_000),
        parent_start_time_source: Some(StartTimeSource::FirstObserved),
        name: "guarded.exe".into(),
        executable_path: None,
        command_line: None,
        parent_name: Some("services.exe".into()),
        username: None,
        started_at_unix_ms: 1_786_283_273_291,
        start_time_source: StartTimeSource::FirstObserved,
    }
}

#[test]
fn raw_telemetry_marks_estimated_start_times_and_unreadable_fields() {
    let event = ProcessStartEvent::from_observation("host_6f218", guarded_process()).unwrap();

    assert_eq!(event.raw["start_time_source"], "first_observed");
    assert_eq!(event.raw["parent_start_time_source"], "first_observed");
    assert!(event.raw["command_line"].is_null());
    assert!(event.raw["username"].is_null());
    assert_eq!(event.process.command_line, "");
    assert!(event.user.is_none());
}

#[test]
fn command_line_keeps_its_original_quoting() {
    let command_line = r#""C:\Program Files\tool.exe"  --name "two words" --empty "" "#;
    let observation = ProcessObservation {
        command_line: Some(command_line.into()),
        ..guarded_process()
    };

    let event = ProcessStartEvent::from_observation("host_6f218", observation).unwrap();

    assert_eq!(event.process.command_line, command_line);
    assert_eq!(event.raw["command_line"], command_line);
}

#[test]
fn unusable_process_identity_is_an_error() {
    for (pid, started_at_unix_ms, name) in [(0, 1_000, "a.exe"), (1, 0, "a.exe"), (1, 1_000, " ")] {
        let observation = ProcessObservation {
            pid,
            started_at_unix_ms,
            name: name.into(),
            ..guarded_process()
        };
        assert!(ProcessStartEvent::from_observation("host_6f218", observation).is_err());
    }
}

#[test]
fn unusable_parent_or_user_is_omitted_without_losing_the_event() {
    let observation = ProcessObservation {
        parent_started_at_unix_ms: Some(0),
        username: Some(" ".into()),
        ..guarded_process()
    };

    let event = ProcessStartEvent::from_observation("host_6f218", observation).unwrap();

    assert!(event.parent.is_none());
    assert!(event.user.is_none());
    assert_eq!(event.raw["parent_pid"], 3012);
}
