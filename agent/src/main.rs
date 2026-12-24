use anyhow::{Context, Result};
use sentinel_agent::{
    buffer::EventBuffer, runtime, sensor::SystemProcessSensor, transport::TelemetryClient,
};
use std::{env, path::PathBuf, time::Duration};

#[tokio::main]
async fn main() -> Result<()> {
    let collector_url = required("SENTINEL_COLLECTOR_URL")?;
    let host_id = required("SENTINEL_HOST_ID")?;
    let agent_token = required("SENTINEL_AGENT_TOKEN")?;
    let buffer_path = env::var_os("SENTINEL_BUFFER_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("sentinel-events.jsonl"));
    let poll_interval = env::var("SENTINEL_POLL_INTERVAL_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value >= 250)
        .unwrap_or(1_000);

    let client = TelemetryClient::new(collector_url, &host_id, agent_token)?;
    let buffer = EventBuffer::open(buffer_path)?;
    let mut sensor = SystemProcessSensor::new()?;

    eprintln!("Sentinel agent started for {host_id}; transparent process polling is active");
    runtime::run(
        &host_id,
        || sensor.poll(),
        &client,
        buffer,
        Duration::from_millis(poll_interval),
        async {
            let _ = tokio::signal::ctrl_c().await;
        },
    )
    .await;

    Ok(())
}

fn required(name: &str) -> Result<String> {
    env::var(name).with_context(|| format!("{name} is required"))
}
