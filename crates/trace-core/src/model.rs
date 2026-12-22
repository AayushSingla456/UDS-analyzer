//! Core data model for parsed traces.

/// A single CAN frame as recorded in the trace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanFrame {
    /// Physical line in a text capture, distinct from its recorded frame counter.
    pub source_line: Option<usize>,
    /// 1-based sequence number from the trace file (used to detect dropped lines).
    pub seq: u64,
    /// Timestamp in microseconds (monotonic; day wraps compensated by the parser).
    pub timestamp_us: u64,
    /// CAN identifier (11-bit standard or 29-bit extended).
    pub id: u32,
    /// `true` if `id` uses the 29-bit extended format.
    pub extended: bool,
    /// Payload bytes (classic CAN: 0..=8).
    pub data: Vec<u8>,
    /// Optional leading flag/channel byte present in some trace formats.
    pub channel: Option<u8>,
}

impl CanFrame {
    pub fn new(seq: u64, timestamp_us: u64, id: u32, extended: bool, data: Vec<u8>) -> Self {
        Self {
            source_line: None,
            seq,
            timestamp_us,
            id,
            extended,
            data,
            channel: None,
        }
    }

    /// Payload length in bytes.
    pub fn dlc(&self) -> usize {
        self.data.len()
    }

    /// For 29-bit ISO 15765-4 diagnostic identifiers (`0x18DAxxxx` / `0x18DBxxxx`),
    /// returns `(target_address, source_address)`.
    pub fn diag_targets(&self) -> Option<(u8, u8)> {
        let top = self.id >> 16;
        if self.extended && (top == 0x18DA || top == 0x18DB) {
            Some(((self.id >> 8) as u8 & 0xFF, self.id as u8 & 0xFF))
        } else {
            None
        }
    }

    /// Formats the frame as `HH:MM:SS.ffffff  ID  data...` for display.
    pub fn display_line(&self) -> String {
        let id_str = if self.extended {
            format!("{:08X}", self.id)
        } else {
            format!("{:03X}", self.id)
        };
        let data: Vec<String> = self.data.iter().map(|b| format!("{b:02X}")).collect();
        format!(
            "{} {:>8} {}",
            crate::model::format_timestamp_us(self.timestamp_us),
            id_str,
            data.join(" ")
        )
    }
}

/// Formats a microseconds-since-midnight timestamp as `HH:MM:SS.ffffff`.
pub fn format_timestamp_us(us: u64) -> String {
    let h = us / 3_600_000_000;
    let m = (us / 60_000_000) % 60;
    let s = (us / 1_000_000) % 60;
    let f = us % 1_000_000;
    format!("{h:02}:{m:02}:{s:02}.{f:06}")
}

/// Formats a duration in microseconds as a human-readable string.
pub fn format_duration_us(us: u64) -> String {
    if us < 1_000 {
        format!("{us} µs")
    } else if us < 1_000_000 {
        format!("{:.3} ms", us as f64 / 1_000.0)
    } else if us < 3_600_000_000 {
        format!("{:.3} s", us as f64 / 1_000_000.0)
    } else {
        format!("{:.2} min", us as f64 / 60_000_000.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_formatting() {
        assert_eq!(format_timestamp_us(0), "00:00:00.000000");
        assert_eq!(format_timestamp_us(1_400_688_369), "00:23:20.688369");
        assert_eq!(
            format_timestamp_us(3_600_000_000 + 61_000_000),
            "01:01:01.000000"
        );
    }

    #[test]
    fn duration_formatting() {
        assert_eq!(format_duration_us(282), "282 µs");
        assert_eq!(format_duration_us(1_500), "1.500 ms");
        assert_eq!(format_duration_us(1_412_000), "1.412 s");
    }

    #[test]
    fn diag_targets_extraction() {
        // 0x18DA5BF1: target 0x5B, source 0xF1
        let f = CanFrame::new(1, 0, 0x18DA5BF1, true, vec![]);
        assert_eq!(f.diag_targets(), Some((0x5B, 0xF1)));
        // 0x18DAF15B: target 0xF1, source 0x5B
        let f = CanFrame::new(1, 0, 0x18DAF15B, true, vec![]);
        assert_eq!(f.diag_targets(), Some((0xF1, 0x5B)));
        // non-diagnostic extended id
        let f = CanFrame::new(1, 0, 0x12345678, true, vec![]);
        assert_eq!(f.diag_targets(), None);
        // standard id
        let f = CanFrame::new(1, 0, 0x7E0, false, vec![]);
        assert_eq!(f.diag_targets(), None);
    }
}
