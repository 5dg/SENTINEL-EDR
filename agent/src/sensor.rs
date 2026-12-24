use crate::{
    event::{ProcessObservation, StartTimeSource},
    windows::{list_processes, process_details, AccountNames, ProcessEntry},
};
use anyhow::Result;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub started_at_unix_ms: i64,
    pub start_time_source: StartTimeSource,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartedProcess {
    pub process: ProcessIdentity,
    pub parent: Option<ProcessIdentity>,
}

pub struct ProcessTracker {
    previous: HashMap<u32, ProcessIdentity>,
}

impl ProcessTracker {
    pub fn new(initial: HashMap<u32, ProcessIdentity>) -> Self {
        Self { previous: initial }
    }

    pub fn observe(&mut self, entries: Vec<ProcessEntry>, now_unix_ms: i64) -> Vec<StartedProcess> {
        let current = entries
            .into_iter()
            .map(|entry| (entry.pid, self.identify(entry, now_unix_ms)))
            .collect();
        let before = self.previous.clone();
        self.update(current)
            .into_iter()
            .map(|process| StartedProcess {
                parent: parent_of(&process, &before, &self.previous),
                process,
            })
            .collect()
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

    fn identify(&self, entry: ProcessEntry, now_unix_ms: i64) -> ProcessIdentity {
        let reported = entry
            .started_at_unix_ms
            .filter(|started_at| *started_at > 0);
        let known = self.previous.get(&entry.pid).filter(|known| {
            known.name == entry.name
                && known.parent_pid == entry.parent_pid
                && match reported {
                    None => true,
                    Some(started_at) => {
                        known.start_time_source == StartTimeSource::FirstObserved
                            && started_at <= known.started_at_unix_ms
                    }
                }
        });
        if let Some(known) = known {
            return known.clone();
        }
        ProcessIdentity {
            pid: entry.pid,
            parent_pid: entry.parent_pid,
            started_at_unix_ms: reported.unwrap_or(now_unix_ms),
            start_time_source: match reported {
                Some(_) => StartTimeSource::OperatingSystem,
                None => StartTimeSource::FirstObserved,
            },
            name: entry.name,
        }
    }
}

fn parent_of(
    child: &ProcessIdentity,
    before: &HashMap<u32, ProcessIdentity>,
    now: &HashMap<u32, ProcessIdentity>,
) -> Option<ProcessIdentity> {
    let parent_pid = child.parent_pid?;
    let earlier = before.get(&parent_pid);
    let Some(current) = now.get(&parent_pid) else {
        return earlier.cloned();
    };
    let already_running = earlier == Some(current);
    let times_are_comparable = [child, current]
        .iter()
        .all(|process| process.start_time_source == StartTimeSource::OperatingSystem);
    let pid_was_reused = !already_running
        && times_are_comparable
        && current.started_at_unix_ms > child.started_at_unix_ms;
    if pid_was_reused {
        earlier.cloned()
    } else {
        Some(current.clone())
    }
}

pub struct SystemProcessSensor {
    tracker: ProcessTracker,
    accounts: AccountNames,
}

impl SystemProcessSensor {
    pub fn new() -> Result<Self> {
        let mut tracker = ProcessTracker::new(HashMap::new());
        tracker.observe(list_processes()?, now_unix_ms());
        Ok(Self {
            tracker,
            accounts: AccountNames::default(),
        })
    }

    pub fn poll(&mut self) -> Result<Vec<ProcessObservation>> {
        let started = self.tracker.observe(list_processes()?, now_unix_ms());
        Ok(started
            .into_iter()
            .map(|started| observation(started, &mut self.accounts))
            .collect())
    }
}

fn now_unix_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn observation(started: StartedProcess, accounts: &mut AccountNames) -> ProcessObservation {
    let StartedProcess { process, parent } = started;
    let reported_start = (process.start_time_source == StartTimeSource::OperatingSystem)
        .then_some(process.started_at_unix_ms);
    let details = process_details(process.pid, reported_start, accounts);
    ProcessObservation {
        pid: process.pid,
        parent_pid: process.parent_pid,
        parent_started_at_unix_ms: parent.as_ref().map(|parent| parent.started_at_unix_ms),
        parent_start_time_source: parent.as_ref().map(|parent| parent.start_time_source),
        name: process.name,
        executable_path: details.executable_path,
        command_line: details.command_line,
        parent_name: parent.map(|parent| parent.name),
        username: details.username,
        started_at_unix_ms: process.started_at_unix_ms,
        start_time_source: process.start_time_source,
    }
}
