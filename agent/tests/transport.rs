use sentinel_agent::{
    event::{ProcessObservation, ProcessStartEvent},
    transport::TelemetryClient,
};
use wiremock::{
    matchers::{body_json, header, method, path},
    Mock, MockServer, ResponseTemplate,
};

#[tokio::test]
async fn telemetry_client_posts_authenticated_normalized_event() {
    let server = MockServer::start().await;
    let event = ProcessStartEvent::from_observation(
        "host_6f218",
        ProcessObservation {
            pid: 4821,
            parent_pid: Some(3012),
            parent_started_at_unix_ms: Some(1_786_283_270_000),
            name: "powershell.exe".into(),
            executable_path: None,
            command_line: vec!["powershell.exe".into(), "-EncodedCommand".into()],
            parent_name: Some("WINWORD.EXE".into()),
            username: None,
            started_at_unix_ms: 1_786_283_273_291,
        },
    )
    .unwrap();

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
