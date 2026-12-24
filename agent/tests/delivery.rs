mod common;

use common::{spawn_waiting_on_stdin, unique_marker, wait_for, RunningProcess};
use serde_json::{json, Value};
use std::{
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use wiremock::{matchers::any, Mock, MockServer, Request, ResponseTemplate};

fn start_agent(collector_url: &str, buffer: &Path) -> RunningProcess {
    RunningProcess::new(
        Command::new(env!("CARGO_BIN_EXE_sentinel-agent"))
            .env("SENTINEL_COLLECTOR_URL", collector_url)
            .env("SENTINEL_HOST_ID", "host_lab")
            .env("SENTINEL_AGENT_TOKEN", "agent-secret")
            .env("SENTINEL_BUFFER_PATH", buffer)
            .env("SENTINEL_POLL_INTERVAL_MS", "250")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

fn stored_event(event_id: &str) -> Value {
    json!({
        "schema_version": "1.0.0",
        "event_id": event_id,
        "event_type": "process_start",
        "timestamp": "2026-08-09T13:41:13.291Z",
        "host_id": "host_lab",
        "source": "sentinel-agent/process",
        "raw": {"pid": 4821},
        "process": {
            "entity_id": "proc_4821_1786282873291",
            "pid": 4821,
            "start_time_unix_ms": 1_786_282_873_291_i64,
            "name": "example.exe",
            "command_line": "example.exe"
        }
    })
}

fn write_buffer(path: &Path, events: &[Value]) {
    let lines: String = events.iter().map(|event| format!("{event}\n")).collect();
    std::fs::write(path, lines).unwrap();
}

fn event_id(request: &Request) -> String {
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    body["event_id"].as_str().unwrap().to_string()
}

async fn wait_for_event(server: &MockServer, wanted: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..600 {
        for request in server.received_requests().await.unwrap() {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            if wanted(&body) {
                return body;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the collector never received the expected event");
}

#[tokio::test(flavor = "multi_thread")]
async fn observed_process_reaches_the_collector() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(201))
        .mount(&server)
        .await;
    let directory = tempfile::tempdir().unwrap();
    let buffer = directory.path().join("events.jsonl");
    write_buffer(&buffer, &[stored_event("evt_ready")]);
    let _agent = start_agent(&server.uri(), &buffer);
    wait_for_event(&server, |event| event["event_id"] == "evt_ready").await;

    let marker = unique_marker("collector delivery");
    let child = spawn_waiting_on_stdin(&marker);

    let event = wait_for_event(&server, |event| event["process"]["pid"] == child.id()).await;
    assert!(event["process"]["command_line"]
        .as_str()
        .unwrap()
        .contains(&marker));
    assert_eq!(event["parent"]["pid"], std::process::id());
}

#[tokio::test(flavor = "multi_thread")]
async fn permanently_rejected_event_is_quarantined_and_the_queue_moves_on() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(|request: &Request| {
            if event_id(request) == "evt_rejected" {
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "a positive parent.pid is required"}))
            } else {
                ResponseTemplate::new(201)
            }
        })
        .mount(&server)
        .await;
    let directory = tempfile::tempdir().unwrap();
    let buffer = directory.path().join("events.jsonl");
    write_buffer(
        &buffer,
        &[stored_event("evt_rejected"), stored_event("evt_accepted")],
    );

    let _agent = start_agent(&server.uri(), &buffer);

    wait_for_event(&server, |event| event["event_id"] == "evt_accepted").await;
    let quarantine =
        std::fs::read_to_string(directory.path().join("events.corrupt.jsonl")).unwrap();
    let record: Value = serde_json::from_str(quarantine.lines().next().unwrap()).unwrap();
    assert_eq!(record["event"], stored_event("evt_rejected"));
    let reason = record["reason"].as_str().unwrap();
    assert!(reason.contains("400"));
    assert!(reason.contains("a positive parent.pid is required"));
    assert_eq!(quarantine.lines().count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn unauthorized_responses_keep_the_event_until_the_collector_accepts_it() {
    let server = MockServer::start().await;
    let attempts = AtomicUsize::new(0);
    Mock::given(any())
        .respond_with(
            move |_: &Request| match attempts.fetch_add(1, Ordering::SeqCst) {
                0 => ResponseTemplate::new(401),
                1 => ResponseTemplate::new(503),
                _ => ResponseTemplate::new(201),
            },
        )
        .mount(&server)
        .await;
    let directory = tempfile::tempdir().unwrap();
    let buffer = directory.path().join("events.jsonl");
    write_buffer(
        &buffer,
        &[stored_event("evt_first"), stored_event("evt_second")],
    );

    let _agent = start_agent(&server.uri(), &buffer);

    wait_for_event(&server, |event| event["event_id"] == "evt_second").await;
    let requests = server.received_requests().await.unwrap();
    let delivered: Vec<String> = requests.iter().take(4).map(event_id).collect();
    assert_eq!(
        delivered,
        ["evt_first", "evt_first", "evt_first", "evt_second"]
    );
    assert!(!directory.path().join("events.corrupt.jsonl").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn observation_continues_while_the_collector_does_not_answer() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(201).set_delay(Duration::from_secs(120)))
        .mount(&server)
        .await;
    let directory = tempfile::tempdir().unwrap();
    let buffer = directory.path().join("events.jsonl");
    write_buffer(&buffer, &[stored_event("evt_unanswered")]);
    let _agent = start_agent(&server.uri(), &buffer);
    wait_for_event(&server, |event| event["event_id"] == "evt_unanswered").await;

    let marker = unique_marker("collector outage");
    let _child = spawn_waiting_on_stdin(&marker);

    wait_for("the new process to be written to the buffer", || {
        std::fs::read_to_string(&buffer)
            .ok()
            .filter(|contents| contents.contains(&marker))
    });
}
