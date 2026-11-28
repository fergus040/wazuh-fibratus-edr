//! Rotating NDJSON file sink for Wazuh `<localfile>` ingestion.
//!
//! Writes one JSON object per line and flushes immediately so the Wazuh Agent
//! `logcollector` sees new EDR telemetry with minimal latency.

use fibratus_common::schema::FibratusEvent;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

/// Thread-safe (single-owner) rotating NDJSON writer.
pub struct RotatingJsonSink {
    path: PathBuf,
    max_bytes: u64,
    current_bytes: u64,
    writer: BufWriter<File>,
}

impl RotatingJsonSink {
    /// Opens (or creates) `path` for appending and rotates when exceeding `max_bytes`.
    pub fn open(path: impl AsRef<Path>, max_bytes: u64) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let existing_len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            max_bytes,
            current_bytes: existing_len,
            writer: BufWriter::new(file),
        })
    }

    /// Writes a single [`FibratusEvent`] as an NDJSON line and flushes it.
    pub fn write_event(&mut self, event: &FibratusEvent) -> io::Result<()> {
        let line = event
            .to_ndjson_line()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let bytes = line.as_bytes();

        if self.max_bytes > 0 && self.current_bytes + bytes.len() as u64 + 1 > self.max_bytes {
            self.rotate()?;
        }

        self.writer.write_all(bytes)?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        self.current_bytes += bytes.len() as u64 + 1;
        Ok(())
    }

    /// Rotates `<path>` to `<path>.1` and opens a fresh `<path>`.
    fn rotate(&mut self) -> io::Result<()> {
        self.writer.flush()?;
        let rotated = PathBuf::from(format!("{}.1", self.path.display()));
        if self.path.exists() {
            fs::rename(&self.path, &rotated)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        self.writer = BufWriter::new(file);
        self.current_bytes = 0;
        Ok(())
    }
}
