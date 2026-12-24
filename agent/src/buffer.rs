use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
};

const ACKNOWLEDGEMENT: &str = r#"{"$acknowledged":1}"#;
const MIN_ACKNOWLEDGED_BEFORE_SNAPSHOT: usize = 1_024;

pub struct EventBuffer {
    path: PathBuf,
    log: Option<File>,
    events: VecDeque<Value>,
    acknowledged_in_log: usize,
}

enum StoredLine {
    Event(Value),
    Corrupt { reason: String, raw_line: String },
}

fn append_quarantine(path: &Path, record: &Value) -> Result<()> {
    let quarantine_path = path.with_extension("corrupt.jsonl");
    let mut writer = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&quarantine_path)
        .with_context(|| format!("open quarantine {}", quarantine_path.display()))?;
    writer.write_all(format!("{record}\n").as_bytes())?;
    writer.sync_all()?;
    Ok(())
}

fn finish_interrupted_snapshot(path: &Path) -> Result<()> {
    let temporary = path.with_extension("jsonl.tmp");
    let ready = path.with_extension("jsonl.tmp.ready");
    if ready.exists() && temporary.exists() {
        replace_buffer(path, &temporary)?;
    }
    if ready.exists() {
        fs::remove_file(&ready)
            .with_context(|| format!("remove recovery marker {}", ready.display()))?;
    } else if temporary.exists() {
        fs::remove_file(&temporary)
            .with_context(|| format!("remove incomplete snapshot {}", temporary.display()))?;
    }
    Ok(())
}

fn replace_buffer(path: &Path, temporary: &Path) -> Result<()> {
    if path.exists() {
        fs::remove_file(path).with_context(|| format!("remove prior buffer {}", path.display()))?;
    }
    fs::rename(temporary, path).with_context(|| {
        format!(
            "replace buffer {} with {}",
            path.display(),
            temporary.display()
        )
    })
}

impl EventBuffer {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create buffer directory {}", parent.display()))?;
        }
        finish_interrupted_snapshot(&path)?;

        let mut stored = VecDeque::new();
        let mut needs_snapshot = false;
        if path.exists() {
            let mut reader = BufReader::new(
                File::open(&path).with_context(|| format!("open buffer {}", path.display()))?,
            );
            let mut line = Vec::new();
            for number in 1.. {
                line.clear();
                let length = reader
                    .read_until(b'\n', &mut line)
                    .with_context(|| format!("read buffer line {number}"))?;
                if length == 0 {
                    break;
                }
                needs_snapshot |= !line.ends_with(b"\n");
                let content = line.trim_ascii();
                if content.is_empty() {
                    continue;
                }
                if content == ACKNOWLEDGEMENT.as_bytes() {
                    stored.pop_front();
                    needs_snapshot = true;
                    continue;
                }
                stored.push_back(match serde_json::from_slice(content) {
                    Ok(event) => StoredLine::Event(event),
                    Err(error) => StoredLine::Corrupt {
                        reason: format!("decode buffer line {number}: {error}"),
                        raw_line: String::from_utf8_lossy(content).into_owned(),
                    },
                });
            }
        }

        let mut events = VecDeque::with_capacity(stored.len());
        for line in stored {
            match line {
                StoredLine::Event(event) => events.push_back(event),
                StoredLine::Corrupt { reason, raw_line } => {
                    append_quarantine(
                        &path,
                        &serde_json::json!({"reason": reason, "raw_line": raw_line}),
                    )?;
                    needs_snapshot = true;
                }
            }
        }

        let mut buffer = Self {
            path,
            log: None,
            events,
            acknowledged_in_log: 0,
        };
        if needs_snapshot {
            buffer.write_snapshot()?;
        } else {
            buffer.log = Some(buffer.open_log()?);
        }
        Ok(buffer)
    }

    pub fn push<T: Serialize>(&mut self, event: &T) -> Result<()> {
        self.push_all(std::slice::from_ref(event))
    }

    pub fn push_all<T: Serialize>(&mut self, events: &[T]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut lines = Vec::new();
        let mut values = Vec::with_capacity(events.len());
        for event in events {
            let value = serde_json::to_value(event)?;
            serde_json::to_writer(&mut lines, &value)?;
            lines.push(b'\n');
            values.push(value);
        }
        self.append(&lines, true)?;
        self.events.extend(values);
        Ok(())
    }

    pub fn peek(&self) -> Option<&Value> {
        self.events.front()
    }

    pub fn ack(&mut self) -> Result<()> {
        if self.events.pop_front().is_none() {
            return Ok(());
        }
        if self.log.is_none() {
            return self.write_snapshot();
        }
        self.acknowledged_in_log += 1;
        if self.events.is_empty() {
            return self.clear_log();
        }
        if self.acknowledged_in_log >= MIN_ACKNOWLEDGED_BEFORE_SNAPSHOT
            && self.acknowledged_in_log >= self.events.len()
        {
            return self.write_snapshot();
        }
        self.append(format!("{ACKNOWLEDGEMENT}\n").as_bytes(), false)
    }

    pub fn quarantine_front(&mut self, reason: &str) -> Result<()> {
        let Some(event) = self.events.front() else {
            return Ok(());
        };
        append_quarantine(
            &self.path,
            &serde_json::json!({"reason": reason, "event": event}),
        )?;
        self.ack()
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    fn open_log(&self) -> Result<File> {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .with_context(|| format!("open buffer {}", self.path.display()))
    }

    fn append(&mut self, lines: &[u8], sync: bool) -> Result<()> {
        if self.log.is_none() {
            self.write_snapshot()?;
        }
        let mut log = self.log.take().context("buffer log is not open")?;
        log.write_all(lines)
            .and_then(|()| if sync { log.sync_data() } else { Ok(()) })
            .with_context(|| format!("append to buffer {}", self.path.display()))?;
        self.log = Some(log);
        Ok(())
    }

    fn clear_log(&mut self) -> Result<()> {
        self.log = None;
        let log = OpenOptions::new()
            .write(true)
            .open(&self.path)
            .with_context(|| format!("open buffer {}", self.path.display()))?;
        log.set_len(0)
            .with_context(|| format!("clear buffer {}", self.path.display()))?;
        self.log = Some(self.open_log()?);
        self.acknowledged_in_log = 0;
        Ok(())
    }

    fn write_snapshot(&mut self) -> Result<()> {
        self.log = None;
        finish_interrupted_snapshot(&self.path)?;
        let temporary = self.path.with_extension("jsonl.tmp");
        let ready = self.path.with_extension("jsonl.tmp.ready");
        {
            let mut writer = BufWriter::new(
                File::create(&temporary)
                    .with_context(|| format!("create buffer snapshot {}", temporary.display()))?,
            );
            for event in &self.events {
                serde_json::to_writer(&mut writer, event)?;
                writer.write_all(b"\n")?;
            }
            writer.flush()?;
            writer.get_ref().sync_all()?;
        }
        File::create(&ready)
            .and_then(|marker| marker.sync_all())
            .with_context(|| format!("create snapshot marker {}", ready.display()))?;
        replace_buffer(&self.path, &temporary)?;
        fs::remove_file(&ready)
            .with_context(|| format!("remove snapshot marker {}", ready.display()))?;
        self.log = Some(self.open_log()?);
        self.acknowledged_in_log = 0;
        Ok(())
    }
}
