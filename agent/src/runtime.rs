use crate::{
    buffer::EventBuffer,
    event::{ProcessObservation, ProcessStartEvent},
    transport::{SendError, TelemetryClient},
};
use anyhow::Result;
use std::{future::Future, time::Duration};
use tokio::time::{interval, sleep_until, Instant, MissedTickBehavior};

const FIRST_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);

pub async fn run(
    host_id: &str,
    mut observe: impl FnMut() -> Result<Vec<ProcessObservation>>,
    client: &TelemetryClient,
    mut buffer: EventBuffer,
    poll_interval: Duration,
    shutdown: impl Future<Output = ()>,
) {
    let mut timer = interval(poll_interval);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut unsaved = Vec::new();
    let mut retry_delay = FIRST_RETRY_DELAY;
    let mut next_attempt = Instant::now();
    let mut delivery = None;
    tokio::pin!(shutdown);

    loop {
        if delivery.is_none() {
            delivery = next_event(&mut buffer).map(|event| {
                Box::pin(async move {
                    sleep_until(next_attempt).await;
                    client.send(&event).await
                })
            });
        }
        tokio::select! {
            _ = &mut shutdown => break,
            _ = timer.tick() => {
                match observe() {
                    Ok(observations) => unsaved.extend(normalize(host_id, observations)),
                    Err(error) => eprintln!("process observation failed: {error:#}"),
                }
                save(&mut buffer, &mut unsaved);
            }
            Some(outcome) = async { Some(delivery.as_mut()?.await) } => {
                delivery = None;
                let settled = match outcome {
                    Ok(()) => buffer.ack(),
                    Err(SendError::Rejected(reason)) => {
                        eprintln!("quarantining event rejected by the collector: {reason}");
                        buffer.quarantine_front(&reason)
                    }
                    Err(SendError::Undelivered(reason)) => {
                        eprintln!(
                            "delivery failed, {} events queued, retrying in {}s: {reason}",
                            buffer.len(),
                            retry_delay.as_secs()
                        );
                        next_attempt = Instant::now() + retry_delay;
                        retry_delay = (retry_delay * 2).min(MAX_RETRY_DELAY);
                        continue;
                    }
                };
                retry_delay = FIRST_RETRY_DELAY;
                next_attempt = Instant::now();
                if let Err(error) = settled {
                    eprintln!("buffer update failed: {error:#}");
                    next_attempt += FIRST_RETRY_DELAY;
                }
            }
        }
    }
    save(&mut buffer, &mut unsaved);
}

fn normalize(
    host_id: &str,
    observations: Vec<ProcessObservation>,
) -> impl Iterator<Item = ProcessStartEvent> + '_ {
    observations.into_iter().filter_map(move |observation| {
        ProcessStartEvent::from_observation(host_id, observation)
            .inspect_err(|error| eprintln!("skipping process observation: {error:#}"))
            .ok()
    })
}

fn save(buffer: &mut EventBuffer, unsaved: &mut Vec<ProcessStartEvent>) {
    match buffer.push_all(unsaved) {
        Ok(()) => unsaved.clear(),
        Err(error) => eprintln!(
            "buffer write failed, {} events held in memory: {error:#}",
            unsaved.len()
        ),
    }
}

fn next_event(buffer: &mut EventBuffer) -> Option<ProcessStartEvent> {
    loop {
        match serde_json::from_value(buffer.peek()?.clone()) {
            Ok(event) => return Some(event),
            Err(error) => {
                eprintln!("quarantining unreadable buffered event: {error}");
                if let Err(error) = buffer.quarantine_front(&error.to_string()) {
                    eprintln!("quarantine failed: {error:#}");
                    return None;
                }
            }
        }
    }
}
