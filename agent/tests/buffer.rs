use sentinel_agent::buffer::EventBuffer;
use serde_json::json;

#[test]
fn buffer_persists_fifo_events_across_reopen_and_acknowledgement() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");

    {
        let mut buffer = EventBuffer::open(&path).unwrap();
        buffer.push(&json!({"event_id": "evt_1"})).unwrap();
        buffer.push(&json!({"event_id": "evt_2"})).unwrap();
        assert_eq!(buffer.len(), 2);
    }

    let mut reopened = EventBuffer::open(&path).unwrap();
    assert_eq!(reopened.peek().unwrap()["event_id"], "evt_1");
    reopened.ack().unwrap();
    assert_eq!(reopened.peek().unwrap()["event_id"], "evt_2");
    reopened.ack().unwrap();
    assert!(reopened.is_empty());
}

#[test]
fn quarantine_preserves_unreadable_event_before_removing_it_from_delivery_queue() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let mut buffer = EventBuffer::open(&path).unwrap();
    buffer.push(&json!({"event_id": "evt_corrupt"})).unwrap();

    buffer.quarantine_front("missing process contract").unwrap();

    assert!(buffer.is_empty());
    let quarantine =
        std::fs::read_to_string(directory.path().join("events.corrupt.jsonl")).unwrap();
    assert!(quarantine.contains("evt_corrupt"));
    assert!(quarantine.contains("missing process contract"));
}

#[test]
fn open_recovers_completed_temporary_snapshot_after_interrupted_replace() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let temporary = directory.path().join("events.jsonl.tmp");
    let ready = directory.path().join("events.jsonl.tmp.ready");
    std::fs::write(&path, "{\"event_id\":\"evt_stale\"}\n").unwrap();
    std::fs::write(&temporary, "{\"event_id\":\"evt_recovered\"}\n").unwrap();
    std::fs::write(&ready, "").unwrap();

    let recovered = EventBuffer::open(&path).unwrap();

    assert_eq!(recovered.peek().unwrap()["event_id"], "evt_recovered");
    assert!(path.exists());
    assert!(!temporary.exists());
    assert!(!ready.exists());
}

#[test]
fn open_quarantines_malformed_jsonl_and_keeps_later_valid_events() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    std::fs::write(&path, "{not-json}\n{\"event_id\":\"evt_valid\"}\n").unwrap();

    let buffer = EventBuffer::open(&path).unwrap();

    assert_eq!(buffer.len(), 1);
    assert_eq!(buffer.peek().unwrap()["event_id"], "evt_valid");
    let quarantine =
        std::fs::read_to_string(directory.path().join("events.corrupt.jsonl")).unwrap();
    assert!(quarantine.contains("{not-json}"));
    assert!(quarantine.contains("decode buffer line 1"));
}
