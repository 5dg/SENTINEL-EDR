use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartTimeSource {
    OperatingSystem,
    FirstObserved,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ProcessObservation {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub parent_started_at_unix_ms: Option<i64>,
    pub parent_start_time_source: Option<StartTimeSource>,
    pub name: String,
    pub executable_path: Option<String>,
    pub command_line: Option<String>,
    pub parent_name: Option<String>,
    pub username: Option<String>,
    pub started_at_unix_ms: i64,
    pub start_time_source: StartTimeSource,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessStartEvent {
    pub schema_version: String,
    pub event_id: String,
    pub event_type: String,
    pub timestamp: DateTime<Utc>,
    pub host_id: String,
    pub source: String,
    pub raw: serde_json::Value,
    pub process: ProcessEntity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<ParentProcess>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<EventUser>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessEntity {
    pub entity_id: String,
    pub pid: u32,
    pub start_time_unix_ms: i64,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub command_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParentProcess {
    pub entity_id: String,
    pub pid: u32,
    pub start_time_unix_ms: i64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventUser {
    pub name: String,
}

fn process_entity_id(pid: u32, started_at_unix_ms: i64) -> String {
    format!("proc_{pid}_{started_at_unix_ms}")
}

impl ProcessStartEvent {
    pub fn from_observation(
        host_id: impl Into<String>,
        observation: ProcessObservation,
    ) -> Result<Self> {
        let host_id = host_id.into();
        if host_id.trim().is_empty() {
            bail!("host_id must not be empty");
        }
        if observation.name.trim().is_empty() {
            bail!("process {} has no name", observation.pid);
        }
        if observation.pid == 0 || observation.started_at_unix_ms <= 0 {
            bail!(
                "process {} has no usable pid and start time",
                observation.pid
            );
        }

        let raw = serde_json::to_value(&observation)?;
        let timestamp = DateTime::from_timestamp_millis(observation.started_at_unix_ms)
            .ok_or_else(|| anyhow::anyhow!("process start timestamp is out of range"))?;
        let event_id = Uuid::new_v4().simple().to_string();
        let parent = observation
            .parent_pid
            .zip(observation.parent_started_at_unix_ms)
            .filter(|(pid, started_at)| *pid > 0 && *started_at > 0)
            .map(|(pid, started_at)| ParentProcess {
                entity_id: process_entity_id(pid, started_at),
                pid,
                start_time_unix_ms: started_at,
                name: observation
                    .parent_name
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or_else(|| "unknown".to_string()),
            });
        let user = observation
            .username
            .filter(|name| !name.trim().is_empty())
            .map(|name| EventUser { name });

        Ok(Self {
            schema_version: "1.0.0".to_string(),
            event_id: format!("evt_{event_id}"),
            event_type: "process_start".to_string(),
            timestamp,
            host_id,
            source: "sentinel-agent/process".to_string(),
            raw,
            process: ProcessEntity {
                entity_id: process_entity_id(observation.pid, observation.started_at_unix_ms),
                pid: observation.pid,
                start_time_unix_ms: observation.started_at_unix_ms,
                name: observation.name,
                path: observation.executable_path,
                command_line: observation.command_line.unwrap_or_default(),
            },
            parent,
            user,
        })
    }
}
