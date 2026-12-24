use sentinel_agent::{
    buffer::EventBuffer,
    event::{ProcessObservation, StartTimeSource},
    runtime,
    transport::TelemetryClient,
};
use serde_json::Value;
use std::{collections::VecDeque, time::Duration};
use wiremock::{matchers::any, Mock, MockServer, ResponseTemplate};

fn observation(pid: u32, name: &str) -> ProcessObservation {
    ProcessObservation {
        pid,
        parent_pid: None,
        parent_started_at_unix_ms: None,
        parent_start_time_source: None,
        name: name.into(),
        executable_path: None,
        command_line: None,
        parent_name: None,
        username: None,
        started_at_unix_ms: 1_786_283_273_291,
        start_time_source: StartTimeSource::OperatingSystem,
    }
}

async fn run_with(
    server: &MockServer,
    buffer: EventBuffer,
    mut polls: VecDeque<anyhow::Result<Vec<ProcessObservation>>>,
    duration: Duration,
) {
    let client = TelemetryClient::with_timeout(
        server.uri(),
        "host_lab",
        "agent-secret",
        Duration::from_millis(500),
    )
    .unwrap();
    runtime::run(
        "host_lab",
        || polls.pop_front().unwrap_or_else(|| Ok(Vec::new())),
        &client,
        buffer,
        Duration::from_millis(20),
        tokio::time::sleep(duration),
    )
    .await;
}

async fn delivered_pids(server: &MockServer) -> Vec<u64> {
    let requests = server.received_requests().await.unwrap();
    requests
        .iter()
        .map(|request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            body["process"]["pid"].as_u64().unwrap()
        })
        .collect()
}

#[tokio::test]
async fn unusable_observations_and_failed_polls_do_not_stop_later_ones() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(201))
        .mount(&server)
        .await;
    let directory = tempfile::tempdir().unwrap();
    let buffer = EventBuffer::open(directory.path().join("events.jsonl")).unwrap();
    let polls = VecDeque::from([
        Ok(vec![
            observation(10, "a.exe"),
            observation(11, ""),
            observation(12, "b.exe"),
        ]),
        Err(anyhow::anyhow!("process list unavailable")),
        Ok(vec![observation(13, "c.exe")]),
    ]);

    run_with(&server, buffer, polls, Duration::from_secs(2)).await;

    assert_eq!(delivered_pids(&server).await, [10, 12, 13]);
}

#[tokio::test]
async fn unanswered_request_is_retried_and_order_is_kept() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(201).set_delay(Duration::from_secs(60)))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(201))
        .mount(&server)
        .await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let buffer = EventBuffer::open(&path).unwrap();
    let polls = VecDeque::from([
        Ok(vec![observation(10, "a.exe")]),
        Ok(vec![observation(11, "b.exe")]),
    ]);

    run_with(&server, buffer, polls, Duration::from_secs(5)).await;

    assert_eq!(delivered_pids(&server).await, [10, 10, 11]);
    assert!(EventBuffer::open(&path).unwrap().is_empty());
}

#[tokio::test]
async fn events_survive_a_failed_buffer_write() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(201))
        .mount(&server)
        .await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let buffer = EventBuffer::open(&path).unwrap();
    let write_blocker = std::fs::File::open(&path).unwrap();
    write_blocker.lock().unwrap();
    let polls = VecDeque::from([Ok(vec![observation(10, "a.exe")])]);

    run_with(&server, buffer, polls, Duration::from_secs(2)).await;

    assert_eq!(delivered_pids(&server).await, [10]);
}
