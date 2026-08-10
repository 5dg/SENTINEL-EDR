use sentinel_agent::sensor::{ProcessIdentity, ProcessTracker};
use std::collections::HashMap;

fn process(pid: u32, started_at_unix_ms: i64, name: &str) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        started_at_unix_ms,
        name: name.to_string(),
    }
}

#[test]
fn tracker_emits_only_processes_not_present_in_previous_snapshot() {
    let initial = HashMap::from([
        (100, process(100, 1_000, "explorer.exe")),
        (200, process(200, 2_000, "WINWORD.EXE")),
    ]);
    let mut tracker = ProcessTracker::new(initial);

    let next = HashMap::from([
        (100, process(100, 1_000, "explorer.exe")),
        (200, process(200, 2_000, "WINWORD.EXE")),
        (300, process(300, 3_000, "powershell.exe")),
    ]);

    let created = tracker.update(next);

    assert_eq!(created, vec![process(300, 3_000, "powershell.exe")]);
}

#[test]
fn tracker_treats_pid_reuse_with_a_new_start_time_as_a_new_process() {
    let mut tracker = ProcessTracker::new(HashMap::from([(
        300,
        process(300, 3_000, "powershell.exe"),
    )]));

    let created = tracker.update(HashMap::from([(300, process(300, 9_000, "cmd.exe"))]));

    assert_eq!(created, vec![process(300, 9_000, "cmd.exe")]);
}
