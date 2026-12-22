//! Parser for the diagnostic tool's plain-text trace format:
//!
//! ```text
//! 00000001: @00:23:20.688369: 01 18 da 5b f1 03 22 86 ca 55 55 55 55
//! |        |  |                 |    |                 |
//! |        |  |                 |    |                 +- 8 data bytes
//! |        |  |                 |    +- 29-bit CAN identifier (big endian)
//! |        |  |                 +- leading flag/channel byte (0x01 in observed files)
//! |        |  +- timestamp HH:MM:SS.ffffff
//! |        +- 1-based frame counter
//! ```
//!
//! Frame size layouts (all bytes space-separated, lowercase or uppercase hex):
//! - 13 bytes: flag + 29-bit id + 8 data bytes
//! - 12 bytes: 29-bit id + 8 data bytes (no flag)
//! - 11 bytes: flag + 11-bit id + 8 data bytes
//! - 10 bytes: 11-bit id + 8 data bytes (no flag)

use std::io::BufRead;

use super::{ParseError, ParsedTrace, TraceParser};
use crate::model::CanFrame;

pub struct ToolTextParser;

#[derive(Default)]
struct LineState {
    layout: Option<(usize, usize)>,
    prev_ts: Option<u64>,
    /// Added to every raw timestamp to compensate for day wraps (86400 s each).
    day_offset: u64,
}

impl ToolTextParser {
    /// Splits a leading `HH:MM:SS[.ffffff]:` from `s`, returning the timestamp
    /// text and the remainder after the separator colon.
    fn split_timestamp(s: &str) -> Option<(&str, &str)> {
        let b = s.as_bytes();
        let mut i = 0;
        fn take_digits(b: &[u8], i: &mut usize) -> bool {
            let start = *i;
            while *i < b.len() && b[*i].is_ascii_digit() {
                *i += 1;
            }
            *i > start
        }
        if !take_digits(b, &mut i) || b.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        if !take_digits(b, &mut i) || b.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        if !take_digits(b, &mut i) {
            return None;
        }
        if b.get(i) == Some(&b'.') {
            i += 1;
            if !take_digits(b, &mut i) {
                return None;
            }
        }
        if b.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        Some((&s[..i - 1], &s[i..]))
    }

    /// Parses `HH:MM:SS` or `HH:MM:SS.ffffff` (1..9 fractional digits) into
    /// microseconds since midnight.
    fn parse_timestamp(s: &str) -> Option<u64> {
        let mut parts = s.split(':');
        let h: u64 = parts.next()?.parse().ok()?;
        let m: u64 = parts.next()?.parse().ok()?;
        let sec_part = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let (sec_str, frac) = match sec_part.split_once('.') {
            Some((a, b)) => (a, Some(b)),
            None => (sec_part, None),
        };
        let sec: u64 = sec_str.parse().ok()?;
        if h > 23 || m > 59 || sec > 59 {
            return None;
        }
        let mut us = (h * 3600 + m * 60 + sec) * 1_000_000;
        if let Some(f) = frac {
            if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut buf = [b'0'; 6];
            for (slot, c) in buf.iter_mut().zip(f.bytes()) {
                *slot = c;
            }
            us += std::str::from_utf8(&buf).ok()?.parse().unwrap_or(0);
        }
        Some(us)
    }

    fn parse_line(
        &self,
        line: &str,
        line_no: usize,
        state: &mut LineState,
    ) -> Result<Option<CanFrame>, ParseError> {
        let line = line.trim();
        if line.is_empty() {
            return Ok(None);
        }
        let err = |msg: String| ParseError::Line { line: line_no, msg };

        // --- frame counter ---
        let colon = line
            .find(':')
            .ok_or_else(|| err("missing ':' after frame counter".into()))?;
        let counter = line[..colon].trim();
        if counter.is_empty() || !counter.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err("frame counter is not a decimal number".into()));
        }
        let seq: u64 = counter
            .parse()
            .map_err(|_| err("frame counter out of range".into()))?;

        // --- timestamp ---
        let rest = line[colon + 1..].trim_start();
        let rest = rest
            .strip_prefix('@')
            .ok_or_else(|| err("expected '@' before timestamp".into()))?;
        let (ts_str, after_ts) =
            Self::split_timestamp(rest).ok_or_else(|| err("malformed timestamp".into()))?;
        let raw_ts =
            Self::parse_timestamp(ts_str).ok_or_else(|| err("malformed timestamp".into()))?;
        let rest = after_ts;

        let mut ts = raw_ts + state.day_offset;
        if let Some(prev) = state.prev_ts {
            if ts < prev {
                // timestamp wrapped past midnight
                state.day_offset += 86_400_000_000;
                ts += 86_400_000_000;
            }
        }
        state.prev_ts = Some(ts);

        // --- hex bytes ---
        let mut bytes: Vec<u8> = Vec::with_capacity(16);
        for tok in rest.split_whitespace() {
            if tok.len() != 2 || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(err(format!("invalid hex byte token '{tok}'")));
            }
            bytes.push(u8::from_str_radix(tok, 16).unwrap());
        }
        if bytes.is_empty() {
            return Err(err("frame has no bytes after the timestamp".into()));
        }

        // --- id / data split ---
        // Accelera export: flag + four-byte identifier + variable CAN payload.
        // Keep the legacy full-frame layouts, locking the layout for this file
        // so short records cannot be mistaken for another identifier width.
        let (offset, width) = match state.layout {
            Some(layout) => layout,
            None if bytes.len() >= 5 && bytes[0] == 1 && bytes[1] <= 0x1F
                && u16::from_be_bytes([bytes[1], bytes[2]]) > 0x7FF => (1, 4),
            None => match bytes.len() {
                13 => (1, 4),
                12 => (0, 4),
                11 => (1, 2),
                10 => (0, 2),
                5..=9 if bytes[0] == 1 && bytes[1] <= 0x1F => (1, 4),
                _ => return Err(err("cannot determine CAN layout; expected Accelera flag + 4-byte ID or a full legacy frame".into())),
            },
        };
        let header = offset + width;
        if bytes.len() < header || bytes.len() > header + 8 {
            return Err(err(format!(
                "invalid CAN record length {}; expected header {header} plus 0–8 data bytes",
                bytes.len()
            )));
        }
        state.layout = Some((offset, width));
        let channel = (offset == 1).then_some(bytes[0]);
        let id_bytes = &bytes[offset..header];
        let extended = id_bytes.len() == 4;
        let id = if extended {
            u32::from_be_bytes([id_bytes[0], id_bytes[1], id_bytes[2], id_bytes[3]])
        } else {
            u32::from_be_bytes([0, 0, id_bytes[0], id_bytes[1]])
        };
        if (extended && id >= 0x2000_0000) || (!extended && id > 0x7FF) {
            return Err(err(format!(
                "29-bit identifier 0x{id:08X} exceeds the 29-bit range"
            )));
        }
        let data = bytes[header..].to_vec();

        let mut frame = CanFrame::new(seq, ts, id, extended, data);
        frame.source_line = Some(line_no);
        frame.channel = channel;
        Ok(Some(frame))
    }
}

impl TraceParser for ToolTextParser {
    fn name(&self) -> &'static str {
        "diagnostic-tool text trace"
    }

    fn can_parse(&self, first_line: &str) -> bool {
        let line = first_line.trim();
        let Some(colon) = line.find(':') else {
            return false;
        };
        if colon == 0 {
            return false;
        }
        let counter = &line[..colon];
        if !counter.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let rest = line[colon + 1..].trim_start();
        let Some(rest) = rest.strip_prefix('@') else {
            return false;
        };
        match Self::split_timestamp(rest) {
            Some((ts, _)) => Self::parse_timestamp(ts).is_some(),
            None => false,
        }
    }

    fn parse(&self, first_line: &str, reader: &mut dyn BufRead) -> Result<ParsedTrace, ParseError> {
        let mut state = LineState::default();
        let mut frames: Vec<CanFrame> = Vec::with_capacity(1 << 16);
        let mut total = 0u64;
        let mut skipped = 0u64;
        let mut line_no = 0usize;

        let mut pending: Option<String> = Some(first_line.to_string());
        loop {
            let line = match pending.take() {
                Some(l) => l,
                None => match (&mut *reader).lines().next() {
                    Some(Ok(l)) => l,
                    Some(Err(e)) => return Err(ParseError::Io(e)),
                    None => break,
                },
            };
            line_no += 1;
            total += 1;
            match self.parse_line(&line, line_no, &mut state) {
                Ok(Some(frame)) => frames.push(frame),
                Ok(None) => skipped += 1,
                Err(e) => return Err(e),
            }
        }

        Ok(ParsedTrace {
            format: self.name(),
            frames,
            lines_total: total,
            lines_skipped: skipped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        assert_eq!(
            ToolTextParser::parse_timestamp("00:23:20.688369"),
            Some(1_400_688_369)
        );
        assert_eq!(ToolTextParser::parse_timestamp("00:00:00"), Some(0));
        assert_eq!(
            ToolTextParser::parse_timestamp("01:00:00.5"),
            Some(3_600_500_000)
        );
        assert_eq!(
            ToolTextParser::parse_timestamp("23:59:59.999999"),
            Some(86_399_999_999)
        );
        assert_eq!(ToolTextParser::parse_timestamp("24:00:00"), None);
        assert_eq!(ToolTextParser::parse_timestamp("00:60:00"), None);
        assert_eq!(ToolTextParser::parse_timestamp("12:00"), None);
        assert_eq!(ToolTextParser::parse_timestamp("12:00:00.1234567890"), None);
    }

    #[test]
    fn day_wrap_compensated() {
        let text = "00000001: @23:59:59.999000: 01 18 da 5b f1 01 3e 00 55 55 55 55 55\n\
                    00000002: @00:00:00.001000: 01 18 da f1 5b 02 7e 00 00 00 00 00 00\n";
        let parser = ToolTextParser;
        let result = parse_text(&parser, text).unwrap();
        assert_eq!(result.frames.len(), 2);
        // second frame must be after the first despite the wrap
        assert!(result.frames[1].timestamp_us > result.frames[0].timestamp_us);
        assert_eq!(
            result.frames[1].timestamp_us - result.frames[0].timestamp_us,
            2_000
        );
    }

    #[test]
    fn uppercase_hex_ok() {
        let text = "00000001: @00:00:01.000000: 01 18 DA 5B F1 03 22 F1 90 55 55 55 55\n";
        let parser = ToolTextParser;
        let result = parse_text(&parser, text).unwrap();
        assert_eq!(result.frames[0].id, 0x18DA5BF1);
    }

    #[test]
    fn standard_id_layout() {
        // 11 bytes: flag(1) + 11-bit id(2, big endian: 07 E0 = 0x7E0) + data(8)
        let text = "00000001: @00:00:01.000000: 01 07 e0 02 10 03 00 00 00 00 00\n";
        let parser = ToolTextParser;
        let result = parse_text(&parser, text).unwrap();
        assert_eq!(result.frames[0].id, 0x7E0);
        assert!(!result.frames[0].extended);
        assert_eq!(result.frames[0].data.len(), 8);
    }

    fn parse_text(parser: &ToolTextParser, text: &str) -> Result<ParsedTrace, ParseError> {
        use std::io::Cursor;
        let mut cursor = Cursor::new(text);
        let mut first = String::new();
        std::io::BufRead::read_line(&mut cursor, &mut first).unwrap();
        parser.parse(&first, &mut cursor)
    }
}
