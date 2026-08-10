use crate::event::ProcessObservation;
use std::collections::HashMap;
use sysinfo::{Pid, ProcessesToUpdate, System};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub started_at_unix_ms: i64,
    pub name: String,
}

pub struct ProcessTracker {
    previous: HashMap<u32, ProcessIdentity>,
}

impl ProcessTracker {
    pub fn new(initial: HashMap<u32, ProcessIdentity>) -> Self {
        Self { previous: initial }
    }

    pub fn update(&mut self, current: HashMap<u32, ProcessIdentity>) -> Vec<ProcessIdentity> {
        let mut created: Vec<_> = current
            .iter()
            .filter_map(|(pid, process)| match self.previous.get(pid) {
                Some(previous) if previous.started_at_unix_ms == process.started_at_unix_ms => None,
                _ => Some(process.clone()),
            })
            .collect();
        created.sort_by_key(|process| (process.started_at_unix_ms, process.pid));
        self.previous = current;
        created
    }
}

pub struct SystemProcessSensor {
    system: System,
    tracker: ProcessTracker,
}

impl SystemProcessSensor {
    pub fn new() -> Self {
        let system = System::new_all();
        let tracker = ProcessTracker::new(identities(&system));
        Self { system, tracker }
    }

    pub fn poll(&mut self) -> Vec<ProcessObservation> {
        self.system.refresh_processes(ProcessesToUpdate::All, true);
        let created = self.tracker.update(identities(&self.system));
        created
            .into_iter()
            .filter_map(|identity| observation(&self.system, Pid::from_u32(identity.pid)))
            .collect()
    }
}

impl Default for SystemProcessSensor {
    fn default() -> Self {
        Self::new()
    }
}

fn identities(system: &System) -> HashMap<u32, ProcessIdentity> {
    system
        .processes()
        .values()
        .map(|process| {
            let identity = ProcessIdentity {
                pid: process.pid().as_u32(),
                started_at_unix_ms: process.start_time().saturating_mul(1_000) as i64,
                name: process.name().to_string_lossy().into_owned(),
            };
            (identity.pid, identity)
        })
        .collect()
}

fn observation(system: &System, pid: Pid) -> Option<ProcessObservation> {
    let process = system.process(pid)?;
    let parent_pid = process.parent();
    let parent_process = parent_pid.and_then(|parent| system.process(parent));
    let parent_name = parent_process.map(|parent| parent.name().to_string_lossy().into_owned());
    let parent_started_at_unix_ms =
        parent_process.map(|parent| parent.start_time().saturating_mul(1_000) as i64);

    Some(ProcessObservation {
        pid: pid.as_u32(),
        parent_pid: parent_pid.map(Pid::as_u32),
        parent_started_at_unix_ms,
        name: process.name().to_string_lossy().into_owned(),
        executable_path: process
            .exe()
            .map(|path| path.to_string_lossy().into_owned()),
        command_line: process
            .cmd()
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect(),
        parent_name,
        username: std::env::var("USERNAME").ok(),
        started_at_unix_ms: process.start_time().saturating_mul(1_000) as i64,
    })
}
