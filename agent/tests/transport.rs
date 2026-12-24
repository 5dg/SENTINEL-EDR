use sentinel_agent::{
    event::{ProcessObservation, ProcessStartEvent, StartTimeSource},
    transport::{SendError, TelemetryClient},
};
use std::time::Duration;
use wiremock::{
    matchers::{body_json, header, method, path},
    Mock, MockServer, ResponseTemplate,
};

fn example_event() -> ProcessStartEvent {
    ProcessStartEvent::from_observation(
        "host_6f218",
        ProcessObservation {
            pid: 4821,
            parent_pid: Some(3012),
            parent_started_at_unix_ms: Some(1_786_283_270_000),
            parent_start_time_source: Some(StartTimeSource::OperatingSystem),
            name: "powershell.exe".into(),
            executable_path: None,
            command_line: Some("powershell.exe -EncodedCommand".into()),
            parent_name: Some("WINWORD.EXE".into()),
            username: None,
            started_at_unix_ms: 1_786_283_273_291,
            start_time_source: StartTimeSource::OperatingSystem,
        },
    )
    .unwrap()
}

async fn send_to(response: ResponseTemplate) -> Result<(), SendError> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(response)
        .mount(&server)
        .await;
    TelemetryClient::with_timeout(
        server.uri(),
        "host_6f218",
        "agent-secret",
        Duration::from_secs(2),
    )
    .unwrap()
    .send(&example_event())
    .await
}

#[tokio::test]
async fn telemetry_client_posts_authenticated_normalized_event() {
    let server = MockServer::start().await;
    let event = example_event();

    Mock::given(method("POST"))
        .and(path("/api/v1/hosts/host_6f218/events"))
        .and(header("authorization", "Bearer agent-secret"))
        .and(body_json(&event))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;

    let client = TelemetryClient::new(server.uri(), "host_6f218", "agent-secret").unwrap();
    client.send(&event).await.unwrap();
}

#[tokio::test]
async fn responses_about_the_event_itself_are_permanent_and_carry_the_reason() {
    for status in [400, 409, 413, 422] {
        let response = ResponseTemplate::new(status).set_body_string("reason from collector");
        let Err(SendError::Rejected(reason)) = send_to(response).await else {
            panic!("status {status} must be permanent");
        };
        assert!(reason.contains(&status.to_string()));
        assert!(reason.contains("reason from collector"));
    }
}

#[tokio::test]
async fn responses_not_caused_by_the_event_are_retryable() {
    for status in [
        301, 302, 307, 401, 403, 404, 405, 408, 429, 500, 502, 503, 504,
    ] {
        let response = ResponseTemplate::new(status).insert_header("location", "/elsewhere");
        assert!(
            matches!(send_to(response).await, Err(SendError::Undelivered(_))),
            "status {status} must be retryable"
        );
    }
}

#[tokio::test]
async fn unanswered_request_times_out_as_retryable() {
    let response = ResponseTemplate::new(201).set_delay(Duration::from_secs(60));
    assert!(matches!(
        send_to(response).await,
        Err(SendError::Undelivered(_))
    ));
}

#[tokio::test]
async fn unreachable_collector_is_retryable() {
    let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = unused.local_addr().unwrap();
    drop(unused);
    let client =
        TelemetryClient::new(format!("http://{address}"), "host_6f218", "agent-secret").unwrap();
    assert!(matches!(
        client.send(&example_event()).await,
        Err(SendError::Undelivered(_))
    ));
}

#[tokio::test]
async fn quarantine_reason_is_bounded() {
    let response = ResponseTemplate::new(400).set_body_string("x".repeat(100_000));
    let Err(SendError::Rejected(reason)) = send_to(response).await else {
        panic!("status 400 must be permanent");
    };
    assert!(reason.len() < 2_000);
}
