mod common;

use common::{spawn_waiting_on_stdin, system_executable, unique_marker, wait_for};
use sentinel_agent::{
    event::{ProcessObservation, ProcessStartEvent},
    sensor::SystemProcessSensor,
    windows::{list_processes, process_details, AccountNames},
};
use std::{process::Command, time::SystemTime};

fn observe(sensor: &mut SystemProcessSensor, pid: u32) -> ProcessObservation {
    wait_for("the spawned process to be observed", || {
        sensor
            .poll()
            .unwrap()
            .into_iter()
            .find(|seen| seen.pid == pid)
    })
}

fn current_account() -> String {
    let output = Command::new(system_executable("whoami.exe"))
        .output()
        .unwrap();
    let qualified = String::from_utf8_lossy(&output.stdout).trim().to_string();
    qualified.rsplit('\\').next().unwrap().to_lowercase()
}

#[test]
fn started_process_is_reported_with_its_own_command_line_parent_and_owner() {
    std::env::set_var("USERNAME", "not-the-process-owner");
    let marker = unique_marker("live sensor");
    let mut sensor = SystemProcessSensor::new().unwrap();
    let before = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;

    let child = spawn_waiting_on_stdin(&marker);
    let observation = observe(&mut sensor, child.id());
    let event = ProcessStartEvent::from_observation("host_live", observation).unwrap();

    assert_eq!(event.process.name.to_lowercase(), "findstr.exe");
    assert!(event
        .process
        .path
        .unwrap()
        .to_lowercase()
        .ends_with(r"\system32\findstr.exe"));
    assert!(
        event
            .process
            .command_line
            .ends_with(&format!("\"/C:{marker}\"")),
        "unexpected command line: {}",
        event.process.command_line
    );
    assert!((event.process.start_time_unix_ms - before).abs() < 30_000);

    let parent = event.parent.unwrap();
    let own_name = std::env::current_exe().unwrap();
    assert_eq!(parent.pid, std::process::id());
    assert_eq!(
        parent.name.to_lowercase(),
        own_name
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_lowercase()
    );
    assert!(parent.start_time_unix_ms > 0);
    assert!(parent.start_time_unix_ms <= event.process.start_time_unix_ms);
    assert_eq!(event.user.unwrap().name.to_lowercase(), current_account());
}

#[test]
fn running_process_is_reported_only_once() {
    let mut sensor = SystemProcessSensor::new().unwrap();
    let child = spawn_waiting_on_stdin(&unique_marker("single report"));

    observe(&mut sensor, child.id());

    for _ in 0..3 {
        assert!(sensor
            .poll()
            .unwrap()
            .iter()
            .all(|seen| seen.pid != child.id()));
    }
}

#[test]
fn process_list_has_real_start_times_without_opening_the_processes() {
    let processes = list_processes().unwrap();
    for name in ["services.exe", "csrss.exe", "lsass.exe"] {
        let process = processes
            .iter()
            .find(|process| process.name.eq_ignore_ascii_case(name))
            .unwrap();
        assert!(process.started_at_unix_ms.unwrap() > 0);
    }
}

#[test]
fn details_are_withheld_when_the_pid_belongs_to_another_process_start() {
    let own_pid = std::process::id();
    let started_at = list_processes()
        .unwrap()
        .into_iter()
        .find(|process| process.pid == own_pid)
        .unwrap()
        .started_at_unix_ms
        .unwrap();
    let mut accounts = AccountNames::default();

    let own = process_details(own_pid, Some(started_at), &mut accounts);
    let stale = process_details(own_pid, Some(started_at - 1), &mut accounts);

    assert!(own.command_line.is_some());
    assert_eq!(stale, Default::default());
}

#[test]
fn process_owned_by_the_system_is_not_attributed_to_the_current_account() {
    let services = list_processes()
        .unwrap()
        .into_iter()
        .find(|process| process.name.eq_ignore_ascii_case("services.exe"))
        .unwrap();

    let details = process_details(services.pid, None, &mut AccountNames::default());

    let owner = details.username.map(|name| name.to_lowercase());
    assert_ne!(owner, Some(current_account()));
}
