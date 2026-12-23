//! Additional plain-text CAN trace formats:
//! - Vector ASC (`.asc`)
//! - candump (`.log`, SocketCAN)
//! - generic CSV/TSV with a header (time, id, data columns)
//! - generic whitespace-separated lines (timestamp ... id ... data bytes)

use std::io::BufRead;

use super::{ParseError, ParsedTrace, TraceParser};
use crate::model::CanFrame;

/// Parses a non-negative decimal value where the whole part is measured in
/// `whole_to_us` microseconds (1 s = 1_000_000, 1 ms = 1_000, 1 µs = 1).
fn parse_decimal_us(s: &str, whole_to_us: u64) -> Option<u64> {
    let s = s.trim().trim_start_matches('+');
    if s.is_empty() {
        return None;
    }
    let (whole_s, frac_s) = match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    };
    if whole_s.is_empty() && frac_s.is_empty() {
        return None;
    }
    if !whole_s.bytes().all(|b| b.is_ascii_digit()) || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u64 = if whole_s.is_empty() {
        0
    } else {
        whole_s.parse().ok()?
    };
    let mut frac = 0u64;
    let mut digits = 0u32;
    for b in frac_s.bytes().take(9) {
        frac = frac * 10 + (b - b'0') as u64;
        digits += 1;
    }
    let denom = 10u64.pow(digits);
    let frac_us = (frac.saturating_mul(whole_to_us)) / denom;
    whole.checked_mul(whole_to_us)?.checked_add(frac_us)
}

/// Parses a non-negative decimal seconds value into microseconds without
/// going through floating point (preserves microsecond precision).
fn parse_seconds_us(s: &str) -> Option<u64> {
    parse_decimal_us(s, 1_000_000)
}

fn strip_0x(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

fn parse_id_token(tok: &str) -> Option<(u32, bool)> {
    let raw = strip_0x(tok.trim());
    let trimmed = raw.strip_suffix('x').or_else(|| raw.strip_suffix('X'));
    let had_x = trimmed.is_some();
    let t = trimmed.unwrap_or(raw);
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let value = u32::from_str_radix(t, 16).ok()?;
    let extended = had_x || t.len() > 3 || value > 0x7FF;
    Some((value, extended))
}

fn parse_hex_byte(tok: &str) -> Option<u8> {
    let t = strip_0x(tok.trim());
    if t.is_empty() || t.len() > 2 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u8::from_str_radix(t, 16).ok()
}

/// Splits a CSV line respecting simple double-quoted fields.
fn split_csv_line(line: &str, delim: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == delim && !in_quotes {
            out.push(std::mem::take(&mut cur).trim().to_string());
        } else {
            cur.push(ch);
        }
    }
    out.push(cur.trim().to_string());
    out
}

fn parse_data_field(field: &str) -> Option<Vec<u8>> {
    let t = field.trim().trim_matches(|c| c == '[' || c == ']');
    if t.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in t.split(|c: char| c.is_whitespace() || c == '-' || c == ':' || c == '_') {
        let p = strip_0x(part.trim());
        if p.is_empty() {
            continue;
        }
        if !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if p.len() == 1 {
            out.push(u8::from_str_radix(p, 16).ok()?);
        } else if p.len() % 2 == 0 {
            let bytes = p.as_bytes();
            for pair in bytes.chunks_exact(2) {
                let hi = (pair[0] as char).to_digit(16)?;
                let lo = (pair[1] as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
            }
        } else {
            return None;
        }
    }
    Some(out)
}

fn finish_trace(
    name: &'static str,
    frames: Vec<CanFrame>,
    total: u64,
    skipped: u64,
) -> Result<ParsedTrace, ParseError> {
    if frames.is_empty() {
        return Err(ParseError::Line {
            line: 1,
            msg: format!("no CAN frames recognized in {name} trace"),
        });
    }
    Ok(ParsedTrace {
        format: name,
        frames,
        lines_total: total,
        lines_skipped: skipped,
    })
}

fn feed_lines<F>(
    first_line: &str,
    reader: &mut dyn BufRead,
    mut parse_line: F,
) -> Result<(Vec<CanFrame>, u64, u64), ParseError>
where
    F: FnMut(&str) -> Option<CanFrame>,
{
    let mut frames = Vec::with_capacity(1 << 16);
    let mut total = 0u64;
    let mut skipped = 0u64;
    let mut seq = 0u64;
    let mut handle = |line: &str, frames: &mut Vec<CanFrame>, skipped: &mut u64, seq: &mut u64| {
        if line.trim().is_empty() {
            return;
        }
        if let Some(mut f) = parse_line(line) {
            *seq += 1;
            f.seq = *seq;
            frames.push(f);
        } else {
            *skipped += 1;
        }
    };
    handle(first_line, &mut frames, &mut skipped, &mut seq);
    total += 1;
    for line in reader.lines() {
        let line = line?;
        total += 1;
        handle(&line, &mut frames, &mut skipped, &mut seq);
    }
    Ok((frames, total, skipped))
}

// ---------------------------------------------------------------------------
// Vector ASC
// ---------------------------------------------------------------------------

pub struct AscParser;

fn parse_asc_line(line: &str) -> Option<CanFrame> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let dir = tokens
        .iter()
        .position(|t| t.eq_ignore_ascii_case("rx") || t.eq_ignore_ascii_case("tx"))?;
    if dir < 2 || tokens.len() < dir + 3 {
        return None;
    }
    let ts = parse_seconds_us(tokens[0])?;
    let (id, extended) = parse_id_token(tokens[dir - 1])?;
    let channel = if dir >= 3 {
        tokens[1].parse::<u8>().ok()
    } else {
        None
    };
    // After Rx/Tx expect `d <dlc> <bytes...>` (or `r` for remote frames).
    let mut idx = dir + 1;
    if tokens[idx].eq_ignore_ascii_case("r") {
        let mut f = CanFrame::new(0, ts, id, extended, Vec::new());
        f.channel = channel;
        return Some(f);
    }
    if !tokens[idx].eq_ignore_ascii_case("d") {
        // Some exports use "d 8" split differently; look ahead a little.
        idx = tokens[idx..]
            .iter()
            .position(|t| t.eq_ignore_ascii_case("d"))?
            + idx;
    }
    let dlc: usize = tokens.get(idx + 1)?.parse().ok()?;
    if dlc > 64 {
        return None;
    }
    let start = idx + 2;
    let mut data = Vec::with_capacity(dlc);
    for tok in tokens.get(start..start + dlc)? {
        data.push(parse_hex_byte(tok)?);
    }
    let mut f = CanFrame::new(0, ts, id, extended, data);
    f.channel = channel;
    Some(f)
}

impl TraceParser for AscParser {
    fn name(&self) -> &'static str {
        "Vector ASC (text)"
    }

    fn can_parse(&self, first_line: &str) -> bool {
        let l = first_line.trim();
        let lower = l.to_ascii_lowercase();
        if lower.starts_with("date ")
            || lower.starts_with("base ")
            || lower.starts_with("//")
            || lower.contains("triggerblock")
            || lower.starts_with("internal events")
            || lower.starts_with("timestamps ")
        {
            return true;
        }
        parse_asc_line(l).is_some()
    }

    fn parse_line(&self, line: &str, _line_no: usize) -> Result<Option<CanFrame>, ParseError> {
        Ok(parse_asc_line(line))
    }

    fn parse(&self, first_line: &str, reader: &mut dyn BufRead) -> Result<ParsedTrace, ParseError> {
        let (frames, total, skipped) = feed_lines(first_line, reader, |line| parse_asc_line(line))?;
        finish_trace(self.name(), frames, total, skipped)
    }
}

// ---------------------------------------------------------------------------
// candump (SocketCAN log)
// ---------------------------------------------------------------------------

pub struct CandumpParser;

fn parse_candump_line(line: &str) -> Option<CanFrame> {
    let mut s = line.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let mut ts = 0u64;
    if s.starts_with('(') {
        let end = s.find(')')?;
        ts = parse_seconds_us(&s[1..end])?;
        s = s[end + 1..].trim_start();
    }
    let hash = s.find('#')?;
    let before = s[..hash].trim();
    let id_tok = before.split_whitespace().last()?;
    let (id, extended) = parse_id_token(id_tok)?;
    let data_part = s[hash + 1..].trim();
    let data_part = data_part.split_whitespace().next().unwrap_or("");
    let data = if data_part.eq_ignore_ascii_case("r") || data_part.is_empty() {
        Vec::new()
    } else {
        let clean: String = data_part
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        if clean.is_empty() || clean.len() % 2 != 0 {
            return None;
        }
        let bytes = clean.as_bytes();
        let mut v = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.chunks_exact(2) {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            v.push((hi * 16 + lo) as u8);
        }
        v
    };
    Some(CanFrame::new(0, ts, id, extended, data))
}

impl TraceParser for CandumpParser {
    fn name(&self) -> &'static str {
        "candump (SocketCAN text)"
    }

    fn can_parse(&self, first_line: &str) -> bool {
        parse_candump_line(first_line).is_some()
    }

    fn parse_line(&self, line: &str, _line_no: usize) -> Result<Option<CanFrame>, ParseError> {
        Ok(parse_candump_line(line))
    }

    fn parse(&self, first_line: &str, reader: &mut dyn BufRead) -> Result<ParsedTrace, ParseError> {
        let (frames, total, skipped) =
            feed_lines(first_line, reader, |line| parse_candump_line(line))?;
        finish_trace(self.name(), frames, total, skipped)
    }
}

// ---------------------------------------------------------------------------
// CSV / TSV with header
// ---------------------------------------------------------------------------

pub struct CsvParser;

fn detect_delimiter(line: &str) -> Option<char> {
    for d in [',', ';', '\t'] {
        if line.contains(d) {
            return Some(d);
        }
    }
    None
}

#[derive(Clone, Copy)]
enum TimeUnit {
    Seconds,
    Milliseconds,
    Microseconds,
    Nanoseconds,
}

struct CsvLayout {
    time: Option<usize>,
    id: usize,
    data: usize,
    channel: Option<usize>,
    extended: Option<usize>,
    time_unit: TimeUnit,
}

fn csv_layout(header: &[String], header_is_names: bool) -> Option<CsvLayout> {
    if !header_is_names {
        return Some(CsvLayout {
            time: Some(0),
            id: 1,
            data: 2,
            channel: None,
            extended: None,
            time_unit: TimeUnit::Seconds,
        });
    }
    let lower: Vec<String> = header
        .iter()
        .map(|h| h.trim().to_ascii_lowercase().replace([' ', '-'], "_"))
        .collect();
    let find = |pred: &dyn Fn(&str) -> bool| lower.iter().position(|h| pred(h));
    let time =
        find(&|h| h.contains("time") || h == "ts" || h.starts_with("sec") || h.contains("stamp"));
    let id = find(&|h| {
        h == "id"
            || h.contains("can_id")
            || h.contains("canid")
            || h == "can"
            || h.contains("arb")
            || h == "identifier"
    })?;
    let data = find(&|h| {
        h.contains("data") || h.contains("payload") || h.contains("bytes") || h == "frame"
    })?;
    let channel = find(&|h| h.contains("channel") || h == "ch" || h == "bus");
    let extended = find(&|h| h == "ext" || h.contains("extended") || h == "ide");
    let time_unit = match time.map(|t| lower[t].as_str()) {
        Some(h) if h.contains("ns") => TimeUnit::Nanoseconds,
        Some(h) if h.contains("us") || h.contains("µs") => TimeUnit::Microseconds,
        Some(h) if h.contains("ms") => TimeUnit::Milliseconds,
        _ => TimeUnit::Seconds,
    };
    Some(CsvLayout {
        time,
        id,
        data,
        channel,
        extended,
        time_unit,
    })
}

fn parse_csv_time(s: &str, unit: TimeUnit) -> Option<u64> {
    match unit {
        TimeUnit::Seconds => parse_decimal_us(s, 1_000_000),
        TimeUnit::Milliseconds => parse_decimal_us(s, 1_000),
        TimeUnit::Microseconds => parse_decimal_us(s, 1),
        TimeUnit::Nanoseconds => parse_decimal_us(s, 1).map(|v| v / 1_000),
    }
}

fn parse_csv_row(fields: &[String], layout: &CsvLayout) -> Option<CanFrame> {
    if fields.len() <= layout.id || fields.len() <= layout.data {
        return None;
    }
    let id_field = fields[layout.id].trim();
    let (id, mut extended) = parse_id_token(id_field)?;
    if let Some(ci) = layout.extended {
        if let Some(v) = fields.get(ci) {
            let v = v.trim().to_ascii_lowercase();
            if v == "1" || v == "true" || v == "yes" || v == "ext" || v == "extended" {
                extended = true;
            }
        }
    }
    let data = parse_data_field(&fields[layout.data])?;
    if data.len() > 64 {
        return None;
    }
    let ts = layout
        .time
        .and_then(|ti| fields.get(ti))
        .and_then(|s| parse_csv_time(s, layout.time_unit))
        .unwrap_or(0);
    let channel = layout
        .channel
        .and_then(|ci| fields.get(ci))
        .and_then(|s| s.trim().parse::<u8>().ok());
    let mut f = CanFrame::new(0, ts, id, extended, data);
    f.channel = channel;
    Some(f)
}

impl TraceParser for CsvParser {
    fn name(&self) -> &'static str {
        "CSV/TSV CAN trace"
    }

    fn can_parse(&self, first_line: &str) -> bool {
        let Some(delim) = detect_delimiter(first_line) else {
            return false;
        };
        let fields = split_csv_line(first_line, delim);
        if fields.len() < 3 {
            return false;
        }
        let lower = first_line.to_ascii_lowercase();
        if lower.contains("time") && (lower.contains("id") || lower.contains("can")) {
            return true;
        }
        // Headerless heuristic: timestamp, identifier, payload.
        parse_seconds_us(&fields[0]).is_some()
            && parse_id_token(&fields[1]).is_some()
            && parse_data_field(&fields[2]).is_some()
    }

    fn parse_line(&self, _line: &str, _line_no: usize) -> Result<Option<CanFrame>, ParseError> {
        // For CSV, we need the delimiter and layout context.
        // Since we don't have it for single-line parse, return None.
        // The full parser handles this correctly in `parse()`.
        Ok(None)
    }

    fn parse(&self, first_line: &str, reader: &mut dyn BufRead) -> Result<ParsedTrace, ParseError> {
        let Some(delim) = detect_delimiter(first_line) else {
            return Err(ParseError::Line {
                line: 1,
                msg: "CSV delimiter not found".into(),
            });
        };
        let first_fields = split_csv_line(first_line, delim);
        let lower = first_line.to_ascii_lowercase();
        let header_is_names =
            lower.contains("time") || lower.contains("timestamp") || lower.contains("can_id");
        let layout =
            csv_layout(&first_fields, header_is_names).ok_or_else(|| ParseError::Line {
                line: 1,
                msg: "CSV header must contain recognizable time/id/data columns".into(),
            })?;

        let mut frames = Vec::with_capacity(1 << 16);
        let mut total = 0u64;
        let mut skipped = 0u64;
        let mut seq = 0u64;
        let handle = |line: &str, frames: &mut Vec<CanFrame>, skipped: &mut u64, seq: &mut u64| {
            if line.trim().is_empty() {
                return;
            }
            let fields = split_csv_line(line, delim);
            if let Some(mut f) = parse_csv_row(&fields, &layout) {
                *seq += 1;
                f.seq = *seq;
                frames.push(f);
            } else {
                *skipped += 1;
            }
        };

        if header_is_names {
            skipped += 1;
        } else {
            handle(first_line, &mut frames, &mut skipped, &mut seq);
        }
        total += 1;
        for line in reader.lines() {
            let line = line?;
            total += 1;
            handle(&line, &mut frames, &mut skipped, &mut seq);
        }
        finish_trace(self.name(), frames, total, skipped)
    }
}

// ---------------------------------------------------------------------------
// Generic whitespace-separated trace lines
// ---------------------------------------------------------------------------

pub struct GenericTextParser;

fn parse_generic_line(line: &str) -> Option<CanFrame> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 3 {
        return None;
    }
    let ts = parse_seconds_us(tokens[0])?;
    // Collect trailing 1-2 hex-digit byte tokens (optionally 0x-prefixed).
    let mut bytes_rev: Vec<u8> = Vec::new();
    let mut idx = tokens.len();
    while idx > 2 && bytes_rev.len() < 8 {
        let clean = strip_0x(tokens[idx - 1]);
        if (1..=2).contains(&clean.len()) && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            bytes_rev.push(u8::from_str_radix(clean, 16).ok()?);
            idx -= 1;
        } else {
            break;
        }
    }
    if bytes_rev.is_empty() || idx < 2 {
        return None;
    }
    let id_tok = tokens[idx - 1];
    let (id, extended) = parse_id_token(id_tok)?;
    // A bare small decimal (DLC or channel) is not a CAN identifier.
    if id_tok.len() < 3 && id <= 0x7FF && !id_tok.starts_with("0x") && !id_tok.starts_with("0X") {
        return None;
    }
    bytes_rev.reverse();
    Some(CanFrame::new(0, ts, id, extended, bytes_rev))
}

impl TraceParser for GenericTextParser {
    fn name(&self) -> &'static str {
        "generic text CAN trace"
    }

    fn can_parse(&self, first_line: &str) -> bool {
        parse_generic_line(first_line).is_some()
    }

    fn parse_line(&self, line: &str, _line_no: usize) -> Result<Option<CanFrame>, ParseError> {
        Ok(parse_generic_line(line))
    }

    fn parse(&self, first_line: &str, reader: &mut dyn BufRead) -> Result<ParsedTrace, ParseError> {
        let (frames, total, skipped) =
            feed_lines(first_line, reader, |line| parse_generic_line(line))?;
        finish_trace(self.name(), frames, total, skipped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse_with(parser: &dyn TraceParser, text: &str) -> Result<ParsedTrace, ParseError> {
        let mut cursor = Cursor::new(text);
        let mut first = String::new();
        std::io::BufRead::read_line(&mut cursor, &mut first)?;
        parser.parse(&first, &mut cursor)
    }

    #[test]
    fn decimal_timestamps_are_exact() {
        assert_eq!(parse_seconds_us("0.000001"), Some(1));
        assert_eq!(parse_seconds_us("12.345678"), Some(12_345_678));
        assert_eq!(parse_seconds_us("0"), Some(0));
        assert_eq!(parse_decimal_us("12.345", 1_000), Some(12_345));
    }

    #[test]
    fn vector_asc() {
        let text = "date Tue Dec 21 10:00:00.000 2026\n\
                    base hex  timestamps absolute\n\
                    Begin Triggerblock\n\
                    0.000000 1  18DA5BF1  Rx   d 8 03 22 F1 90 00 00 00 00\n\
                    0.001000 1  18DAF15B  Tx   d 8 07 62 F1 90 00 00 00 04\n\
                    End TriggerBlock\n";
        let parser = AscParser;
        assert!(parser.can_parse(text.lines().next().unwrap()));
        let result = parse_with(&parser, text).unwrap();
        assert_eq!(result.frames.len(), 2);
        assert_eq!(result.frames[0].id, 0x18DA5BF1);
        assert!(result.frames[0].extended);
        assert_eq!(
            result.frames[0].data,
            vec![0x03, 0x22, 0xF1, 0x90, 0, 0, 0, 0]
        );
        assert_eq!(result.frames[0].channel, Some(1));
        assert_eq!(result.frames[1].id, 0x18DAF15B);
        assert_eq!(result.frames[1].timestamp_us, 1000);
    }

    #[test]
    fn candump() {
        let text = "(1700000000.000001) can0 18DA5BF1#0322F19000000000\n\
                    (1700000000.001001) can0 18DAF15B#0762F19000000004\n";
        let parser = CandumpParser;
        assert!(parser.can_parse(text.lines().next().unwrap()));
        let result = parse_with(&parser, text).unwrap();
        assert_eq!(result.frames.len(), 2);
        assert_eq!(result.frames[0].id, 0x18DA5BF1);
        assert_eq!(result.frames[0].data.len(), 8);
        assert_eq!(
            result.frames[1].data,
            vec![0x07, 0x62, 0xF1, 0x90, 0, 0, 0, 4]
        );
    }

    #[test]
    fn csv_with_header_and_proprietary_ids() {
        let text = "Time (s),CAN ID,Data,Channel\n\
                    0.001,0x123,03 22 F1 90,1\n\
                    0.002,0x456,04 62 F1 90 42,1\n";
        let parser = CsvParser;
        assert!(parser.can_parse(text.lines().next().unwrap()));
        let result = parse_with(&parser, text).unwrap();
        assert_eq!(result.frames.len(), 2);
        assert_eq!(result.frames[0].id, 0x123);
        assert!(!result.frames[0].extended);
        assert_eq!(result.frames[0].channel, Some(1));
        assert_eq!(result.frames[1].data, vec![0x04, 0x62, 0xF1, 0x90, 0x42]);
    }

    #[test]
    fn generic_line_with_direction_and_metadata() {
        let text = "1234.567 Rx d=8 len=8 18DA5BF1 03 22 F1 90 00 00 00 00\n";
        let parser = GenericTextParser;
        assert!(parser.can_parse(text.lines().next().unwrap()));
        let result = parse_with(&parser, text).unwrap();
        assert_eq!(result.frames.len(), 1);
        assert_eq!(result.frames[0].id, 0x18DA5BF1);
        assert_eq!(
            result.frames[0].data,
            vec![0x03, 0x22, 0xF1, 0x90, 0, 0, 0, 0]
        );
    }
}
