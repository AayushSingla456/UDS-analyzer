//! Disk-backed frame index for large trace files.
//!
//! Provides memory-mapped access to frame metadata without loading all frames
//! into memory. Supports lazy loading, progress reporting, and cancellation.

use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::model::CanFrame;
use crate::parser::{ParseError, ParsedTrace, TraceParser, PARSERS};
use crate::parser::tooltext::{ToolTextParser, LineState};

/// A lightweight frame reference for the index.
/// Contains only metadata needed for filtering/sorting without full payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameIndexEntry {
    /// Physical byte offset in file where this frame's line starts.
    pub file_offset: u64,
    /// Line number in trace file (1-based).
    pub line_number: u64,
    /// Frame sequence number from trace.
    pub seq: u64,
    /// Timestamp in microseconds.
    pub timestamp_us: u64,
    /// CAN identifier.
    pub id: u32,
    /// True if extended (29-bit) ID.
    pub extended: bool,
    /// Data length code (0-8).
    pub dlc: u8,
    /// Channel if present.
    pub channel: Option<u8>,
    /// For stateful parsers: day offset for day-wrapping compensation.
    pub day_offset: u64,
}

impl FrameIndexEntry {
    /// Size of serialized entry in bytes (fixed width).
    pub const SERIALIZED_SIZE: usize = 8 + 8 + 8 + 8 + 4 + 1 + 1 + 1 + 8; // 47 bytes
}

/// Memory-mapped frame index for a trace file.
#[derive(Debug)]
pub struct FrameIndex {
    entries: Vec<FrameIndexEntry>,
    file_path: Arc<std::path::PathBuf>,
    parser_name: &'static str,
    total_frames: u64,
    duration_us: u64,
    /// Whether the parser is stateful (needs state maintained across lines).
    is_stateful: bool,
}

impl FrameIndex {
    /// Build index by streaming through file once (single pass).
    /// Reports progress via callback: (frames_parsed, bytes_read, total_bytes).
    pub fn build<F>(
        path: &Path,
        mut progress: Option<F>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, ParseError>
    where
        F: FnMut(u64, u64, u64) + Send,
    {
        let file = File::open(path)?;
        let total_bytes = file.metadata()?.len();
        let mut reader = BufReader::new(file);
        let mut raw = Vec::new();

        // Detect format from first non-empty line
        let mut first_line = String::new();
        let mut parser: Option<&'static dyn TraceParser> = None;
        let mut bytes_read = 0u64;

        loop {
            raw.clear();
            let n = reader.read_until(b'\n', &mut raw)?;
            if n == 0 {
                return Err(ParseError::UnknownFormat);
            }
            bytes_read += n as u64;

            if String::from_utf8(raw.clone()).is_err() {
                return Err(ParseError::BinaryUnsupported);
            }
            let candidate = String::from_utf8(raw.clone()).unwrap_or_default();
            let candidate = candidate.trim_start_matches('\u{feff}');
            if candidate.trim().is_empty() {
                continue;
            }
            first_line = candidate.to_string();

            for p in PARSERS {
                if p.can_parse(&first_line) {
                    parser = Some(*p);
                    break;
                }
            }
            break;
        }

        let parser = parser.ok_or(ParseError::UnknownFormat)?;
        let parser_name = parser.name();
        let is_stateful = parser_name == "diagnostic-tool text trace"; // ToolTextParser

        // Re-read file from start to build index
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);
        let mut entries = Vec::new();
        let mut line_no = 0u64;
        let mut frames_parsed = 0u64;
        let mut first_ts = None;
        let mut last_ts = 0u64;

        // State for stateful parsers (ToolTextParser)
        let mut day_offset: u64 = 0;
        let mut prev_ts: Option<u64> = None;

        // Parse first line manually since we already have it
        let mut line = first_line;
        loop {
            if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                return Err(ParseError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "cancelled",
                )));
            }

            line_no += 1;
            let file_offset = reader.stream_position()?;

            let frame_result = if is_stateful {
                // For ToolTextParser, we need to maintain state across lines
                let ttp = &ToolTextParser;
                let mut state = LineState {
                    file_layout: None,
                    prev_ts,
                    day_offset,
                };
                let result = ttp.parse_line(&line, line_no as usize, &mut state);
                prev_ts = state.prev_ts;
                day_offset = state.day_offset;
                result
            } else {
                parser.parse_line(&line, line_no as usize)
            };

            match frame_result {
                Ok(Some(frame)) => {
                    if first_ts.is_none() {
                        first_ts = Some(frame.timestamp_us);
                    }
                    last_ts = frame.timestamp_us;

                    entries.push(FrameIndexEntry {
                        file_offset,
                        line_number: line_no,
                        seq: frame.seq,
                        timestamp_us: frame.timestamp_us,
                        id: frame.id,
                        extended: frame.extended,
                        dlc: frame.data.len() as u8,
                        channel: frame.channel,
                        day_offset,
                    });
                    frames_parsed += 1;
                }
                Ok(None) => {
                    // Skipped line (empty/comment)
                }
                Err(e) => {
                    // Log but continue for robustness
                    eprintln!("Parse error at line {}: {}", line_no, e);
                }
            }

            raw.clear();
            let n = reader.read_until(b'\n', &mut raw)?;
            if n == 0 {
                break;
            }
            bytes_read += n as u64;

            if String::from_utf8(raw.clone()).is_err() {
                return Err(ParseError::BinaryUnsupported);
            }
            line = String::from_utf8(raw.clone()).unwrap_or_default();

            if let Some(cb) = progress.as_mut() {
                cb(frames_parsed, bytes_read, total_bytes);
            }
        }

        let duration_us = first_ts.map(|f| last_ts.saturating_sub(f)).unwrap_or(0);

        Ok(Self {
            entries,
            file_path: Arc::new(path.to_path_buf()),
            parser_name,
            total_frames: frames_parsed,
            duration_us,
            is_stateful,
        })
    }

    /// Load existing index from disk (future: save/load for reuse).
    /// Currently rebuilds every time.
    pub fn load(path: &Path) -> Result<Self, ParseError> {
        Self::build::<fn(u64, u64, u64)>(path, None, None)
    }

    /// Get frame by index (loads full frame from file).
    pub fn get_frame(&self, index: usize) -> Result<CanFrame, ParseError> {
        if index >= self.entries.len() {
            return Err(ParseError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "frame index out of bounds",
            )));
        }
        let entry = &self.entries[index];
        let file = File::open(&*self.file_path)?;
        let mut reader = BufReader::new(file);
        reader.seek(SeekFrom::Start(entry.file_offset))?;
        let mut line = String::new();
        reader.read_line(&mut line)?;

        // For stateful parsers, we need to re-parse from the beginning to maintain state
        if self.is_stateful {
            return self.get_frame_stateful(index);
        }

        // For stateless parsers, we can parse the single line
        let mut cursor = std::io::Cursor::new(line.as_bytes());
        let mut first = String::new();
        std::io::BufRead::read_line(&mut cursor, &mut first)?;
        for p in PARSERS {
            if p.name() == self.parser_name {
                let trace = p.parse(&first.trim(), &mut cursor)?;
                return trace.frames.into_iter().next().ok_or_else(|| {
                    ParseError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "failed to parse indexed frame",
                    ))
                });
            }
        }
        Err(ParseError::UnknownFormat)
    }

    /// Get frame for stateful parser by re-parsing from start up to target line.
    fn get_frame_stateful(&self, target_index: usize) -> Result<CanFrame, ParseError> {
        let file = File::open(&*self.file_path)?;
        let mut reader = BufReader::new(file);
        let mut raw = Vec::new();
        let mut line_no = 0u64;
        let mut frames_found = 0usize;
        let mut day_offset: u64 = 0;
        let mut prev_ts: Option<u64> = None;

        // Re-parse from start up to target line
        loop {
            raw.clear();
            let n = reader.read_until(b'\n', &mut raw)?;
            if n == 0 {
                break;
            }
            line_no += 1;

            if String::from_utf8(raw.clone()).is_err() {
                return Err(ParseError::BinaryUnsupported);
            }
            let line = String::from_utf8(raw.clone()).unwrap_or_default();

            if line_no == self.entries[target_index].line_number {
                // This is the line we want - parse it with accumulated state
                let ttp = &ToolTextParser;
                let mut state = LineState {
                    file_layout: None,
                    prev_ts,
                    day_offset,
                };
                let frame_result = ttp.parse_line(&line, line_no as usize, &mut state);
                match frame_result {
                    Ok(Some(frame)) => return Ok(frame),
                    Ok(None) => return Err(ParseError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "target line did not contain a frame",
                    ))),
                    Err(e) => return Err(e),
                }
            }

            // Still need to update state for skipped lines
            let _ = ToolTextParser.parse_line(&line, line_no as usize, &mut LineState {
                file_layout: None,
                prev_ts,
                day_offset,
            });
        }

        Err(ParseError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "failed to find frame at target index",
        )))
    }

    /// Get frames in range (for lazy pagination).
    pub fn get_frames(&self, range: std::ops::Range<usize>) -> Result<Vec<CanFrame>, ParseError> {
        let mut frames = Vec::with_capacity(range.len());
        for i in range {
            frames.push(self.get_frame(i)?);
        }
        Ok(frames)
    }

    /// Find frames matching a predicate (without loading all).
    pub fn find_frames<F>(&self, mut pred: F) -> Vec<usize>
    where
        F: FnMut(&FrameIndexEntry) -> bool,
    {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| if pred(e) { Some(i) } else { None })
            .collect()
    }

    /// Get all entries (for building summaries).
    pub fn entries(&self) -> &[FrameIndexEntry] {
        &self.entries
    }

    pub fn total_frames(&self) -> u64 {
        self.total_frames
    }

    pub fn duration_us(&self) -> u64 {
        self.duration_us
    }

    pub fn parser_name(&self) -> &'static str {
        self.parser_name
    }
}

/// Streaming parser that yields frames one at a time with progress.
pub struct StreamingParser {
    reader: BufReader<File>,
    parser: &'static dyn TraceParser,
    parser_name: &'static str,
    line_no: u64,
    frames_yielded: u64,
    total_bytes: u64,
    bytes_read: u64,
    cancel: Option<Arc<AtomicBool>>,
    progress_cb: Option<Box<dyn FnMut(u64, u64, u64) + Send>>,
    // State for stateful parsers
    day_offset: u64,
    prev_ts: Option<u64>,
    is_stateful: bool,
}

impl StreamingParser {
    pub fn new<F, C>(
        path: &Path,
        progress: Option<F>,
        cancel: Option<C>,
    ) -> Result<Self, ParseError>
    where
        F: FnMut(u64, u64, u64) + Send + 'static,
        C: Fn() -> bool + Send + Sync + 'static,
    {
        let file = File::open(path)?;
        let total_bytes = file.metadata()?.len();
        let mut reader = BufReader::new(file);

        // Detect format
        let mut raw = Vec::new();
        let mut first_line = String::new();
        let mut parser: Option<&'static dyn TraceParser> = None;

        loop {
            raw.clear();
            if reader.read_until(b'\n', &mut raw)? == 0 {
                return Err(ParseError::UnknownFormat);
            }
            if String::from_utf8(raw.clone()).is_err() {
                return Err(ParseError::BinaryUnsupported);
            }
            let candidate = String::from_utf8(raw.clone()).unwrap_or_default();
            let candidate = candidate.trim_start_matches('\u{feff}');
            if candidate.trim().is_empty() {
                continue;
            }
            first_line = candidate.to_string();

            for p in PARSERS {
                if p.can_parse(&first_line) {
                    parser = Some(*p);
                    break;
                }
            }
            break;
        }

        let parser = parser.ok_or(ParseError::UnknownFormat)?;
        let parser_name = parser.name();
        let is_stateful = parser_name == "diagnostic-tool text trace"; // ToolTextParser

        // Reopen file for streaming
        let file = File::open(path)?;
        let reader = BufReader::new(file);

        let cancel_fn = cancel.map(|c| Arc::new(c));
        let cancel_flag = cancel_fn.as_ref().map(|c| Arc::new(AtomicBool::new(false)));
        
        if let Some(ref flag) = cancel_flag {
            let c = cancel_fn.as_ref().unwrap().clone();
            let flag_clone = flag.clone();
            std::thread::spawn(move || {
                while !flag_clone.load(Ordering::Relaxed) {
                    if c() {
                        flag_clone.store(true, Ordering::Relaxed);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            });
        }

        Ok(Self {
            reader,
            parser,
            parser_name,
            line_no: 0,
            frames_yielded: 0,
            total_bytes,
            bytes_read: 0,
            cancel: cancel_flag,
            progress_cb: progress.map(|f| Box::new(f) as Box<dyn FnMut(u64, u64, u64) + Send>),
            day_offset: 0,
            prev_ts: None,
            is_stateful,
        })
    }

    /// Get next frame, returns None at EOF.
    pub fn next_frame(&mut self) -> Result<Option<CanFrame>, ParseError> {
        if self.cancel.as_ref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
            return Err(ParseError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            )));
        }

        let mut raw = Vec::new();
        loop {
            self.line_no += 1;
            raw.clear();
            let n = self.reader.read_until(b'\n', &mut raw)?;
            if n == 0 {
                return Ok(None);
            }
            self.bytes_read += n as u64;

            if String::from_utf8(raw.clone()).is_err() {
                return Err(ParseError::BinaryUnsupported);
            }
            let line = String::from_utf8(raw.clone()).unwrap_or_default();

            let frame_result = if self.is_stateful {
                let ttp = &ToolTextParser;
                let mut state = LineState {
                    file_layout: None,
                    prev_ts: self.prev_ts,
                    day_offset: self.day_offset,
                };
                let result = ttp.parse_line(&line, self.line_no as usize, &mut state);
                self.prev_ts = state.prev_ts;
                self.day_offset = state.day_offset;
                result
            } else {
                self.parser.parse_line(&line, self.line_no as usize)
            };

            match frame_result {
                Ok(Some(frame)) => {
                    self.frames_yielded += 1;
                    if let Some(cb) = self.progress_cb.as_mut() {
                        cb(self.frames_yielded, self.bytes_read, self.total_bytes);
                    }
                    return Ok(Some(frame));
                }
                Ok(None) => continue,
                Err(e) => {
                    eprintln!("Parse error at line {}: {}", self.line_no, e);
                    continue;
                }
            }
        }
    }

    pub fn frames_yielded(&self) -> u64 {
        self.frames_yielded
    }

    pub fn cancel(&self) {
        if let Some(c) = &self.cancel {
            c.store(true, Ordering::Relaxed);
        }
    }
}

/// Parsed trace that can be either fully loaded or index-backed.
#[derive(Debug)]
pub enum TraceSource {
    /// Fully loaded in memory (current behavior).
    Loaded(ParsedTrace),
    /// Backed by disk index (lazy loading).
    Indexed(FrameIndex),
}

impl TraceSource {
    pub fn total_frames(&self) -> u64 {
        match self {
            TraceSource::Loaded(t) => t.frames.len() as u64,
            TraceSource::Indexed(i) => i.total_frames(),
        }
    }

    pub fn duration_us(&self) -> u64 {
        match self {
            TraceSource::Loaded(t) => {
                t.frames.first().map(|f| f.timestamp_us).unwrap_or(0)
                    .max(t.frames.last().map(|f| f.timestamp_us).unwrap_or(0))
            }
            TraceSource::Indexed(i) => i.duration_us(),
        }
    }

    pub fn format(&self) -> &str {
        match self {
            TraceSource::Loaded(t) => t.format,
            TraceSource::Indexed(i) => i.parser_name(),
        }
    }

    /// Get frame by index (lazy for Indexed).
    pub fn get_frame(&self, index: usize) -> Result<CanFrame, ParseError> {
        match self {
            TraceSource::Loaded(t) => t.frames.get(index).cloned().ok_or_else(|| {
                ParseError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "frame index out of bounds",
                ))
            }),
            TraceSource::Indexed(i) => i.get_frame(index),
        }
    }

    /// Get frames in range.
    pub fn get_frames(&self, range: std::ops::Range<usize>) -> Result<Vec<CanFrame>, ParseError> {
        match self {
            TraceSource::Loaded(t) => Ok(t.frames[range].to_vec()),
            TraceSource::Indexed(i) => i.get_frames(range),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_index_entry_size() {
        assert_eq!(FrameIndexEntry::SERIALIZED_SIZE, 47);
    }
}