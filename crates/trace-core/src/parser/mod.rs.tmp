//! Trace file format detection and parsing.

pub mod formats;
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
    #[error("unrecognized trace format (supported: Accelera text, Vector ASC, candump, CSV/TSV, generic text)")]
    UnknownFormat,
    #[error("binary trace file detected (not supported yet; supported: Accelera text, Vector ASC, candump, CSV/TSV, generic text)")]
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
}

const PARSERS: &[&dyn TraceParser] = &[
    &tooltext::ToolTextParser,
    &formats::AscParser,
    &formats::CandumpParser,
    &formats::CsvParser,
    &formats::GenericTextParser,
];

/// Detects the format of `path` and parses it.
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
        assert_eq!(result.frames[0].timestamp_us, 1_400_688_369);
        assert_eq!(result.frames[1].id, 0x18DAF15B);
        assert_eq!(result.frames[1].seq, 2);
    }

    #[test]
    fn rejects_foreign_format() {
        let parser = tooltext::ToolTextParser;
        assert!(!parser.can_parse("1234.567 Rx d=8 len=8 18DA5BF1 03 22 F1 90 00 00 00 00 00"));
        assert!(!parser.can_parse("garbage"));
    }

    #[test]
    fn detects_other_common_formats() {
        assert!(formats::AscParser.can_parse("date Tue Dec 21 10:00:00.000 2026"));
        assert!(formats::CandumpParser.can_parse("(1.250000) can0 123#1122"));
        assert!(formats::CsvParser.can_parse("Time (s),CAN ID,Data"));
        assert!(formats::GenericTextParser
            .can_parse("1.25 Rx d=8 len=8 18DA5BF1 03 22 F1 90 00 00 00 00"));
    }

    #[test]
    fn bad_line_reports_line_number() {
        let text = "00000001: @00:00:01.000000: 01 18 da 5b f1 03 22 86 ca 55 55 55 55\n\
                    00000002: @00:00:02.000000: 01 18 da 5b f1 03 22 zz 86 ca 55 55 55\n";
        let parser = tooltext::ToolTextParser;
        let mut cursor = Cursor::new(text);
        let mut first = String::new();
        std::io::BufRead::read_line(&mut cursor, &mut first).unwrap();
        let err = parser.parse(&first, &mut cursor).unwrap_err();
        match err {
            ParseError::Line { line, .. } => assert_eq!(line, 2),
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
