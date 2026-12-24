use sentinel_agent::buffer::EventBuffer;
use serde_json::{json, Value};
use std::{io::Write, path::Path, time::Instant};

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

fn queued_ids(buffer: &mut EventBuffer) -> Vec<String> {
    let mut ids = Vec::new();
    while let Some(event) = buffer.peek() {
        ids.push(event["event_id"].as_str().unwrap().to_string());
        buffer.ack().unwrap();
    }
    ids
}

fn numbered(range: std::ops::Range<usize>) -> Vec<Value> {
    range
        .map(|number| json!({"event_id": format!("evt_{number}")}))
        .collect()
}

fn ids(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|number| format!("evt_{number}")).collect()
}

fn copy_queue_files(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

#[test]
fn open_quarantines_lines_that_are_not_utf8() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    std::fs::write(&path, b"\xff\xfe\x00broken\n{\"event_id\":\"evt_1\"}\n").unwrap();

    let mut buffer = EventBuffer::open(&path).unwrap();

    assert_eq!(queued_ids(&mut buffer), ["evt_1"]);
    let quarantine =
        std::fs::read_to_string(directory.path().join("events.corrupt.jsonl")).unwrap();
    assert!(quarantine.contains("broken"));
}

#[test]
fn append_after_a_torn_final_line_keeps_both_neighbours_readable() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    std::fs::write(&path, "{\"event_id\":\"evt_1\"}\n{\"event_id\":\"ev").unwrap();

    let mut buffer = EventBuffer::open(&path).unwrap();
    buffer.push(&json!({"event_id": "evt_2"})).unwrap();
    drop(buffer);

    let mut reopened = EventBuffer::open(&path).unwrap();
    assert_eq!(queued_ids(&mut reopened), ["evt_1", "evt_2"]);
}

#[test]
fn append_after_a_final_line_without_newline_keeps_both_events() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    std::fs::write(&path, "{\"event_id\":\"evt_1\"}").unwrap();

    let mut buffer = EventBuffer::open(&path).unwrap();
    buffer.push(&json!({"event_id": "evt_2"})).unwrap();
    drop(buffer);

    let mut reopened = EventBuffer::open(&path).unwrap();
    assert_eq!(queued_ids(&mut reopened), ["evt_1", "evt_2"]);
}

#[test]
fn malformed_line_is_quarantined_once_across_restarts() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    std::fs::write(&path, "{not-json}\n{\"event_id\":\"evt_1\"}\n").unwrap();

    for _ in 0..3 {
        EventBuffer::open(&path).unwrap();
    }

    let quarantine =
        std::fs::read_to_string(directory.path().join("events.corrupt.jsonl")).unwrap();
    assert_eq!(quarantine.lines().count(), 1);
}

#[test]
fn acknowledged_events_do_not_return_when_a_later_event_is_still_queued() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let mut buffer = EventBuffer::open(&path).unwrap();
    buffer.push_all(&numbered(0..10)).unwrap();
    for _ in 0..4 {
        buffer.ack().unwrap();
    }
    buffer.push_all(&numbered(10..12)).unwrap();
    drop(buffer);

    let mut reopened = EventBuffer::open(&path).unwrap();

    assert_eq!(queued_ids(&mut reopened), ids(4..12));
}

#[test]
fn damaged_delivered_line_does_not_consume_an_undelivered_event() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let mut buffer = EventBuffer::open(&path).unwrap();
    buffer.push_all(&numbered(0..3)).unwrap();
    buffer.ack().unwrap();
    drop(buffer);
    let damaged = std::fs::read_to_string(&path).unwrap().replacen(
        "{\"event_id\":\"evt_0\"}",
        "{\"event_id\":#evt_0\"}",
        1,
    );
    std::fs::write(&path, damaged).unwrap();

    let mut reopened = EventBuffer::open(&path).unwrap();

    assert_eq!(queued_ids(&mut reopened), ids(1..3));
}

#[test]
fn every_truncation_of_the_queue_file_recovers_a_contiguous_queue() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let mut buffer = EventBuffer::open(&path).unwrap();
    buffer.push_all(&numbered(0..3)).unwrap();
    buffer.ack().unwrap();
    buffer.push_all(&numbered(3..5)).unwrap();
    buffer.ack().unwrap();
    drop(buffer);
    let complete = std::fs::read(&path).unwrap();

    for length in 0..=complete.len() {
        let crashed = tempfile::tempdir().unwrap();
        let crashed_path = crashed.path().join("events.jsonl");
        std::fs::write(&crashed_path, &complete[..length]).unwrap();
        let mut recovered = EventBuffer::open(&crashed_path).unwrap();
        recovered.push(&json!({"event_id": "evt_new"})).unwrap();
        drop(recovered);

        let queue = queued_ids(&mut EventBuffer::open(&crashed_path).unwrap());
        let (last, earlier) = queue.split_last().unwrap();
        assert_eq!(last, "evt_new");
        if let Some(first) = earlier.first() {
            let start: usize = first.trim_start_matches("evt_").parse().unwrap();
            assert!(start <= 2);
            assert_eq!(earlier, ids(start..start + earlier.len()));
        }
    }
}

#[test]
fn copy_taken_after_any_operation_reopens_with_the_live_queue() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let mut buffer = EventBuffer::open(&path).unwrap();
    buffer.push_all(&numbered(0..2_600)).unwrap();

    for acknowledged in 1..=2_600 {
        buffer.ack().unwrap();
        if acknowledged % 100 == 0 || (1_290..1_310).contains(&acknowledged) {
            let copy = tempfile::tempdir().unwrap();
            copy_queue_files(directory.path(), copy.path());
            let mut reopened = EventBuffer::open(copy.path().join("events.jsonl")).unwrap();
            assert_eq!(queued_ids(&mut reopened), ids(acknowledged..2_600));
        }
    }
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
}

#[test]
fn incomplete_snapshot_is_discarded_and_the_original_queue_is_kept() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    std::fs::write(
        &path,
        "{\"event_id\":\"evt_1\"}\n{\"event_id\":\"evt_2\"}\n",
    )
    .unwrap();
    let mut temporary = std::fs::File::create(directory.path().join("events.jsonl.tmp")).unwrap();
    temporary
        .write_all(b"{\"event_id\":\"evt_1\"}\n{\"ev")
        .unwrap();
    drop(temporary);

    let mut buffer = EventBuffer::open(&path).unwrap();

    assert_eq!(queued_ids(&mut buffer), ["evt_1", "evt_2"]);
}

#[test]
fn append_and_acknowledge_cost_does_not_grow_with_the_backlog() {
    let padding = "x".repeat(1_024);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let lines: String = (0..20_000)
        .map(|number| format!("{{\"event_id\":\"evt_{number}\",\"padding\":\"{padding}\"}}\n"))
        .collect();
    std::fs::write(&path, lines).unwrap();
    let mut buffer = EventBuffer::open(&path).unwrap();

    let started = Instant::now();
    for number in 0..100 {
        buffer
            .push(&json!({"event_id": format!("evt_new_{number}")}))
            .unwrap();
        buffer.ack().unwrap();
    }

    assert_eq!(buffer.len(), 20_000);
    assert!(
        started.elapsed().as_secs() < 10,
        "200 operations took {:?}",
        started.elapsed()
    );
}

#[test]
fn failed_append_can_be_repeated_without_losing_or_duplicating_events() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.jsonl");
    let mut buffer = EventBuffer::open(&path).unwrap();
    buffer.push_all(&numbered(0..2)).unwrap();
    let write_blocker = std::fs::File::open(&path).unwrap();
    write_blocker.lock().unwrap();

    assert!(buffer.push(&json!({"event_id": "evt_2"})).is_err());
    assert_eq!(buffer.len(), 2);
    buffer.push(&json!({"event_id": "evt_2"})).unwrap();
    drop(buffer);

    let mut reopened = EventBuffer::open(&path).unwrap();
    assert_eq!(queued_ids(&mut reopened), ids(0..3));
}
