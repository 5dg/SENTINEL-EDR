use anyhow::{Context, Result};
use sentinel_agent::{
    buffer::EventBuffer, event::ProcessStartEvent, sensor::SystemProcessSensor,
    transport::TelemetryClient,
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
    let mut sensor = SystemProcessSensor::new();
    let mut buffer = EventBuffer::open(buffer_path)?;
    let mut timer = tokio::time::interval(Duration::from_millis(poll_interval));

    eprintln!("Sentinel agent started for {host_id}; transparent process polling is active");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = timer.tick() => {
                for observation in sensor.poll() {
                    let event = ProcessStartEvent::from_observation(&host_id, observation)?;
                    buffer.push(&event)?;
                }
                flush_buffer(&client, &mut buffer).await;
            }
        }
    }

    Ok(())
}

async fn flush_buffer(client: &TelemetryClient, buffer: &mut EventBuffer) {
    while let Some(raw) = buffer.peek().cloned() {
        let event: ProcessStartEvent = match serde_json::from_value(raw) {
            Ok(event) => event,
            Err(error) => {
                eprintln!("quarantining unreadable buffered event: {error}");
                if buffer.quarantine_front(&error.to_string()).is_err() {
                    return;
                }
                continue;
            }
        };
        if client.send(&event).await.is_err() {
            return;
        }
        if buffer.ack().is_err() {
            return;
        }
    }
}

fn required(name: &str) -> Result<String> {
    env::var(name).with_context(|| format!("{name} is required"))
}
