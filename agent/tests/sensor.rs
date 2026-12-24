use sentinel_agent::{
    event::StartTimeSource,
    sensor::{ProcessIdentity, ProcessTracker, StartedProcess},
    windows::ProcessEntry,
};
use std::collections::HashMap;

fn process(pid: u32, started_at_unix_ms: i64, name: &str) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        parent_pid: None,
        started_at_unix_ms,
        start_time_source: StartTimeSource::OperatingSystem,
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

fn entry(pid: u32, parent_pid: u32, started_at_unix_ms: Option<i64>, name: &str) -> ProcessEntry {
    ProcessEntry {
        pid,
        parent_pid: Some(parent_pid),
        started_at_unix_ms,
        name: name.to_string(),
    }
}

fn tracker_with(entries: Vec<ProcessEntry>, now_unix_ms: i64) -> ProcessTracker {
    let mut tracker = ProcessTracker::new(HashMap::new());
    tracker.observe(entries, now_unix_ms);
    tracker
}

fn only(started: Vec<StartedProcess>) -> StartedProcess {
    assert_eq!(started.len(), 1);
    started.into_iter().next().unwrap()
}

#[test]
fn unknown_start_time_uses_the_first_observation_and_stays_stable() {
    let mut tracker = tracker_with(vec![], 1_000);
    for unknown in [None, Some(0), Some(-5)] {
        let mut tracker = tracker_with(vec![], 1_000);
        let started = only(tracker.observe(vec![entry(300, 4, unknown, "guarded.exe")], 2_000));
        assert_eq!(started.process.started_at_unix_ms, 2_000);
        assert_eq!(
            started.process.start_time_source,
            StartTimeSource::FirstObserved
        );
    }

    tracker.observe(vec![entry(300, 4, None, "guarded.exe")], 2_000);
    for now in [3_000, 4_000] {
        assert!(tracker
            .observe(vec![entry(300, 4, None, "guarded.exe")], now)
            .is_empty());
    }
    let child = only(tracker.observe(
        vec![
            entry(300, 4, None, "guarded.exe"),
            entry(301, 300, Some(4_500), "child.exe"),
        ],
        5_000,
    ));
    let parent = child.parent.unwrap();
    assert_eq!(parent.started_at_unix_ms, 2_000);
    assert_eq!(parent.start_time_source, StartTimeSource::FirstObserved);
}

#[test]
fn unknown_start_time_that_becomes_readable_is_not_reported_as_a_second_process() {
    let mut tracker = tracker_with(vec![entry(300, 4, None, "guarded.exe")], 2_000);

    assert!(tracker
        .observe(vec![entry(300, 4, Some(1_500), "guarded.exe")], 3_000)
        .is_empty());
    assert!(tracker
        .observe(vec![entry(300, 4, None, "guarded.exe")], 4_000)
        .is_empty());
}

#[test]
fn pid_reuse_is_detected_when_start_times_are_unknown() {
    let guarded = || entry(300, 4, None, "guarded.exe");
    let replacements = [
        entry(300, 4, None, "other.exe"),
        entry(300, 8, None, "guarded.exe"),
        entry(300, 4, Some(2_500), "guarded.exe"),
    ];
    for replacement in replacements {
        let mut tracker = tracker_with(vec![guarded()], 2_000);
        let started = only(tracker.observe(vec![replacement.clone()], 3_000));
        assert_eq!(started.process.name, replacement.name);
        assert_ne!(started.process.started_at_unix_ms, 2_000);
    }

    let mut tracker = tracker_with(vec![guarded()], 2_000);
    tracker.observe(vec![], 3_000);
    let restarted = only(tracker.observe(vec![guarded()], 4_000));
    assert_eq!(restarted.process.started_at_unix_ms, 4_000);
}

#[test]
fn parent_that_exited_between_polls_is_still_reported() {
    let mut tracker = tracker_with(vec![entry(200, 4, Some(1_000), "WINWORD.EXE")], 1_500);

    let started =
        only(tracker.observe(vec![entry(300, 200, Some(2_000), "powershell.exe")], 2_500));

    assert_eq!(started.parent.unwrap().name, "WINWORD.EXE");
}

#[test]
fn process_that_reused_the_parent_pid_is_not_reported_as_the_parent() {
    let reused_pid = || entry(200, 4, Some(3_000), "unrelated.exe");
    let child = || entry(300, 200, Some(2_000), "powershell.exe");

    let mut tracker = tracker_with(vec![entry(200, 4, Some(1_000), "WINWORD.EXE")], 1_500);
    let started = tracker.observe(vec![reused_pid(), child()], 3_500);
    assert_eq!(started[0].process.pid, 300);
    assert_eq!(started[0].parent.as_ref().unwrap().name, "WINWORD.EXE");

    let mut tracker = tracker_with(vec![], 1_500);
    let started = tracker.observe(vec![reused_pid(), child()], 3_500);
    assert_eq!(started[0].process.pid, 300);
    assert_eq!(started[0].parent, None);
}

#[test]
fn running_parent_is_kept_when_the_clock_was_set_back() {
    let parent = || entry(200, 4, Some(9_000), "WINWORD.EXE");
    let mut tracker = tracker_with(vec![parent()], 9_500);

    let started = only(tracker.observe(
        vec![parent(), entry(300, 200, Some(2_000), "powershell.exe")],
        2_500,
    ));

    assert_eq!(started.parent.unwrap().name, "WINWORD.EXE");
}
