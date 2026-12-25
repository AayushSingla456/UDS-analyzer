//! Trace file format detection and parsing.

pub mod formats;
pub mod index;
pub mod tooltext;

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use thiserror::Error;

use crate::model::CanFrame;


#[derive(Debug, Error)]
pub enum ParseError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("line {line}: {msg}")]
    Line { line: usize, msg: String },
    #[error("unrecognized trace format (supported: diagnostic-tool text, Vector ASC, candump, CSV/TSV, generic text)")]
    UnknownFormat,
    #[error("binary trace file detected (not supported yet; supported: diagnostic-tool text, Vector ASC, candump, CSV/TSV, generic text)")]
    BinaryUnsupported,
}

/// A parsed trace: frames plus file-level statistics.
#[derive(Debug)]
pub struct ParsedTrace {
    /// Name of the parser that handled the file.
    pub format: &'static str,
    pub frames: Vec<CanFrame>,
    pub lines_total: u64,
    pub lines_skipped: u64,
}

/// A parser for one concrete trace file format.
pub trait TraceParser {
    fn name(&self) -> &'static str;
    /// Returns true if `first_line` looks like this format.
    fn can_parse(&self, first_line: &str) -> bool;
    /// Parses the trace. The `first_line` has already been read from `reader`.
    fn parse(&self, first_line: &str, reader: &mut dyn BufRead) -> Result<ParsedTrace, ParseError>;
    /// Parse a single line into a frame (used for streaming/indexing).
    /// Default implementation delegates to `parse` for single-line parses.
    fn parse_line(&self, line: &str, line_no: usize) -> Result<Option<CanFrame>, ParseError> {
        let mut cursor = std::io::Cursor::new(line.as_bytes());
        let mut first = String::new();
        std::io::BufRead::read_line(&mut cursor, &mut first)?;
        let mut trace = self.parse(&first.trim(), &mut cursor)?;
        Ok(trace.frames.into_iter().next())
    }
}

const PARSERS: &[&dyn TraceParser] = &[
    &tooltext::ToolTextParser,
    &formats::AscParser,
    &formats::CandumpParser,
    &formats::CsvParser,
    &formats::GenericTextParser,
];

/// Detects the format of `path` and parses it fully into memory.
pub fn parse_file(path: &Path) -> Result<ParsedTrace, ParseError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut raw = Vec::new();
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
        let first = candidate.to_string();
        for parser in PARSERS {
            if parser.can_parse(&first) {
                return parser.parse(&first, &mut reader);
            }
        }
        return Err(ParseError::UnknownFormat);
    }
}

/// Builds a disk-backed frame index for `path`.
/// Does not load frames into memory; only stores metadata for lazy loading.
/// `progress` callback: (frames_parsed, bytes_read, total_bytes).
/// `cancel` flag: if set to true, aborts and returns error.
pub fn parse_file_indexed<F>(
    path: &Path,
    progress: Option<F>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<FrameIndex, ParseError>
where
    F: FnMut(u64, u64, u64) + Send,
{
    FrameIndex::build(path, progress, cancel)
}

/// Creates a streaming parser that yields frames one at a time.
/// `progress` callback: (frames_yielded, bytes_read, total_bytes).
/// `cancel` callback: returns true to abort.
pub fn parse_file_streaming<F, C>(
    path: &Path,
    progress: Option<F>,
    cancel: Option<C>,
) -> Result<StreamingParser, ParseError>
where
    F: FnMut(u64, u64, u64) + Send + 'static,
    C: Fn() -> bool + Send + Sync + 'static,
{
    StreamingParser::new(path, progress, cancel)
}

/// Parse result that can be either fully loaded or index-backed.
pub use crate::parser::index::TraceSource;
/// Memory-mapped frame index for lazy loading and progress reporting.
pub use crate::parser::index::FrameIndex;
/// Streaming parser for lazy frame iteration with progress/cancellation.
pub use crate::parser::index::StreamingParser;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_inline_trace() {
        let text = "00000001: @00:23:20.688369: 01 18 da 5b f1 03 22 86 ca 55 55 55 55\n\
                    00000002: @00:23:20.688651: 01 18 da f1 5b 07 62 86 ca 00 00 00 04\n";
        let parser = tooltext::ToolTextParser;
        assert!(parser.can_parse(text.lines().next().unwrap()));
        let mut cursor = Cursor::new(text);
        let mut first = String::new();
        std::io::BufRead::read_line(&mut cursor, &mut first).unwrap();
        let result = parser.parse(&first, &mut cursor).unwrap();
        assert_eq!(result.frames.len(), 2);
        assert_eq!(result.frames[0].id, 0x18DA5BF1);
        assert!(result.frames[0].extended);
        assert_eq!(
            result.frames[0].data,
            vec![0x03, 0x22, 0x86, 0xCA, 0x55, 0x55, 0x55, 0x55]
        );
    }

    #[test]
    fn detects_other_common_formats() {
        // Vector ASC
        let asc = "date Tue Dec 22 00:00:00 2026\nbase hex  timestamps absolute\ninternal events logged\n0.000000 1  123             Rx   d 8 03 22 F1 90 00 00 00 00";
        assert!(formats::AscParser.can_parse(asc.lines().next().unwrap()));

        // candump
        let candump = "(0.000000) CAN 1 123#0322F19000000000";
        assert!(formats::CandumpParser.can_parse(candump.lines().next().unwrap()));

        // CSV
        let csv = "timestamp,can_id,data\n0.000000,0x123,03 22 F1 90";
        assert!(formats::CsvParser.can_parse(csv.lines().next().unwrap()));
    }

    #[test]
    fn bad_line_reports_line_number() {
        // Test with a truly invalid line - wrong hex format
        let text = "00000001: @00:00:00.000000: 01 18 da 5b f1 g2\n00000002: @00:00:01.000000: 01 18 da 5b f1 03 22 86 ca 55 55 55 55\n";
        let parser = tooltext::ToolTextParser;
        let mut cursor = Cursor::new(text);
        let mut first = String::new();
        std::io::BufRead::read_line(&mut cursor, &mut first).unwrap();
        let err = parser.parse(&first, &mut cursor);
        assert!(matches!(err, Err(ParseError::Line { line: 1, .. })));
    }

    #[test]
    fn rejects_foreign_format() {
        let text = "not a trace format at all";
        let parser = tooltext::ToolTextParser;
        assert!(!parser.can_parse(text));
    }
}