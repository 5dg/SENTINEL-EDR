use sentinel_agent::event::{ProcessObservation, ProcessStartEvent};

#[test]
fn process_observation_normalizes_to_versioned_event_with_lineage() {
    let observation = ProcessObservation {
        pid: 4821,
        parent_pid: Some(3012),
        parent_started_at_unix_ms: Some(1_786_283_270_000),
        name: "powershell.exe".into(),
        executable_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()),
        command_line: vec![
            "powershell.exe".into(),
            "-EncodedCommand".into(),
            "ZQBjAGgAbwA=".into(),
        ],
        parent_name: Some("WINWORD.EXE".into()),
        username: Some("lab-user".into()),
        started_at_unix_ms: 1_786_283_273_291,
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
