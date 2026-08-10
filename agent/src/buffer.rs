use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
};

pub struct EventBuffer {
    path: PathBuf,
    events: VecDeque<Value>,
}

fn append_quarantine(path: &Path, record: &Value) -> Result<()> {
    let quarantine_path = path.with_extension("corrupt.jsonl");
    let mut writer = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&quarantine_path)
        .with_context(|| format!("open quarantine {}", quarantine_path.display()))?;
    serde_json::to_writer(&mut writer, record)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    writer.sync_all()?;
    Ok(())
}

impl EventBuffer {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create buffer directory {}", parent.display()))?;
        }
        let temporary = path.with_extension("jsonl.tmp");
        let ready = path.with_extension("jsonl.tmp.ready");
        if ready.exists() && temporary.exists() {
            if path.exists() {
                fs::remove_file(&path)
                    .with_context(|| format!("remove stale buffer {}", path.display()))?;
            }
            fs::rename(&temporary, &path).with_context(|| {
                format!(
                    "recover buffer {} from {}",
                    path.display(),
                    temporary.display()
                )
            })?;
        }
        if ready.exists() {
            fs::remove_file(&ready)
                .with_context(|| format!("remove recovery marker {}", ready.display()))?;
        } else if temporary.exists() {
            fs::remove_file(&temporary)
                .with_context(|| format!("remove incomplete snapshot {}", temporary.display()))?;
        }

        let mut events = VecDeque::new();
        if path.exists() {
            let reader = BufReader::new(
                File::open(&path).with_context(|| format!("open buffer {}", path.display()))?,
            );
            for (index, line) in reader.lines().enumerate() {
                let line = line.with_context(|| format!("read buffer line {}", index + 1))?;
                if !line.trim().is_empty() {
                    match serde_json::from_str(&line) {
                        Ok(event) => events.push_back(event),
                        Err(error) => append_quarantine(
                            &path,
                            &serde_json::json!({
                                "reason": format!("decode buffer line {}: {error}", index + 1),
                                "raw_line": line,
                            }),
                        )?,
                    }
                }
            }
        }
        Ok(Self { path, events })
    }

    pub fn push<T: Serialize>(&mut self, event: &T) -> Result<()> {
        self.events.push_back(serde_json::to_value(event)?);
        self.persist()
    }

    pub fn peek(&self) -> Option<&Value> {
        self.events.front()
    }

    pub fn ack(&mut self) -> Result<()> {
        self.events.pop_front();
        self.persist()
    }

    pub fn quarantine_front(&mut self, reason: &str) -> Result<()> {
        let Some(event) = self.events.front() else {
            return Ok(());
        };
        append_quarantine(
            &self.path,
            &serde_json::json!({"reason": reason, "event": event}),
        )?;
        self.events.pop_front();
        self.persist()
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    fn persist(&self) -> Result<()> {
        let temporary = self.path.with_extension("jsonl.tmp");
        let ready = self.path.with_extension("jsonl.tmp.ready");
        if ready.exists() {
            fs::remove_file(&ready)
                .with_context(|| format!("remove stale marker {}", ready.display()))?;
        }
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
        let marker = File::create(&ready)
            .with_context(|| format!("create snapshot marker {}", ready.display()))?;
        marker.sync_all()?;
        if self.path.exists() {
            fs::remove_file(&self.path)
                .with_context(|| format!("remove prior buffer {}", self.path.display()))?;
        }
        fs::rename(&temporary, &self.path).with_context(|| {
            format!(
                "replace buffer {} with {}",
                self.path.display(),
                temporary.display()
            )
        })?;
        fs::remove_file(&ready)
            .with_context(|| format!("remove snapshot marker {}", ready.display()))?;
        Ok(())
    }
}
