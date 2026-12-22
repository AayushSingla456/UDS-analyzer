//! Minimal SAE J1939 helpers used to describe non-UDS 29-bit CAN traffic.
//!
//! This is intentionally a small, dependency-free decoder for common
//! identifiers and signals. Unknown PGNs remain visible as raw PGN numbers;
//! they are never guessed.

/// Extracts the 18-bit Parameter Group Number from a 29-bit J1939 identifier.
/// For PDU1 formats (PF < 240) the PS byte is a destination address and is
/// not part of the PGN.
pub fn pgn(id: u32) -> u32 {
    let pf = (id >> 16) & 0xFF;
    if pf < 240 {
        (id >> 8) & 0x3FF00
    } else {
        (id >> 8) & 0x3FFFF
    }
}

/// Source address (low byte of the 29-bit identifier).
pub fn source_address(id: u32) -> u8 {
    (id & 0xFF) as u8
}

/// Destination address for PDU1 (destination-specific) frames.
pub fn destination_address(id: u32) -> Option<u8> {
    let pf = (id >> 16) & 0xFF;
    if pf < 240 {
        Some(((id >> 8) & 0xFF) as u8)
    } else {
        None
    }
}

/// Known J1939 PGN names. Unknown/proprietary PGNs return `None` or a generic
/// "Proprietary" label only for the standard proprietary PGN ranges.
pub fn pgn_name(pgn: u32) -> Option<&'static str> {
    Some(match pgn {
        0xEF00 => "Proprietary A",
        0xF001 => "EBC1 — Electronic Brake Controller 1",
        0xF002 => "EBC2 — Electronic Brake Controller 2",
        0xF003 => "EEC2 — Electronic Engine Controller 2",
        0xF004 => "EEC1 — Electronic Engine Controller 1",
        0xF005 => "EEC3 — Electronic Engine Controller 3",
        0xFEF1 => "CCVS1 — Cruise Control/Vehicle Speed 1",
        0xFEF2 => "CCVS2 — Cruise Control/Vehicle Speed 2",
        0xFECA => "DM1 — Active Diagnostic Trouble Codes",
        0xFECB => "DM2 — Previously Active Diagnostic Trouble Codes",
        0xFECC => "DM3 — Diagnostic Data Clear/Reset",
        0xFF00..=0xFFFF => "Proprietary B",
        _ => return None,
    })
}

/// Decodes a few well-known J1939 signals from the latest payload.
/// Unknown or unavailable values are omitted.
pub fn decode_signals(id: u32, data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    match pgn(id) {
        // EEC1: bytes 4-5 (little endian) = engine speed, 0.125 rpm/bit.
        0xF004 => {
            if data.len() >= 5 {
                let raw = u16::from_le_bytes([data[3], data[4]]);
                if raw != 0xFFFF && raw != 0xFFFE {
                    out.push(format!(
                        "Engine speed (SPN 190): {:.3} rpm",
                        f64::from(raw) * 0.125
                    ));
                }
            }
        }
        // CCVS1: bytes 2-3 (little endian) = wheel-based vehicle speed,
        // 1/256 km/h per bit.
        0xFEF1 => {
            if data.len() >= 3 {
                let raw = u16::from_le_bytes([data[1], data[2]]);
                if raw != 0xFFFF && raw != 0xFFFE {
                    out.push(format!(
                        "Vehicle speed (SPN 84): {:.2} km/h",
                        f64::from(raw) / 256.0
                    ));
                }
            }
        }
        _ => {}
    }
    out
}

/// One fault code decoded from a DM1/DM2 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct J1939Fault {
    pub spn: u32,
    pub fmi: u8,
    pub oc: u8,
    pub cm: bool,
    pub lamps_hex: u8,
}

/// Parses the lamp byte of a DM1/DM2 message into a readable summary.
pub fn lamp_summary(byte: u8) -> String {
    let lamp = |shift: u8| match (byte >> shift) & 0x03 {
        0 => "off",
        1 => "on",
        2 => "reserved",
        _ => "n/a",
    };
    format!(
        "MIL {}, red {}, amber {}, protect {}",
        lamp(0),
        lamp(2),
        lamp(4),
        lamp(6)
    )
}

/// Decodes a single-frame DM1/DM2 payload (8 bytes) into fault codes.
/// Empty slots (all 0xFF) and SPN 0 placeholders are ignored.
pub fn decode_dm_faults(data: &[u8], lamps_hex: u8) -> Vec<J1939Fault> {
    let mut out = Vec::new();
    if data.len() < 8 {
        return out;
    }
    for slot in 0..2 {
        let start = 2 + slot * 4;
        if start + 4 > data.len() {
            break;
        }
        let b = &data[start..start + 4];
        if b.iter().all(|&x| x == 0xFF) {
            continue;
        }
        let spn = u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2] & 0xE0) << 11);
        if spn == 0 {
            continue;
        }
        out.push(J1939Fault {
            spn,
            fmi: b[2] & 0x1F,
            oc: b[3] & 0x7F,
            cm: b[3] & 0x80 != 0,
            lamps_hex,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pgn_extraction_handles_pdu1_and_pdu2() {
        assert_eq!(pgn(0x0CF00400), 0xF004);
        assert_eq!(pgn(0x18FEF100), 0xFEF1);
        assert_eq!(pgn(0x18FECA5B), 0xFECA);
        assert_eq!(pgn(0x1CFF3B03), 0xFF3B);
        // PDU2 (PF >= 240): PS is part of PGN, not destination.
        assert_eq!(pgn(0x18F00000), 0xF000);
        assert_eq!(destination_address(0x18F00000), None);
        // 0x0CF00400 has PF=0xF0 (240), also PDU2, no destination.
        assert_eq!(destination_address(0x0CF00400), None);
        assert_eq!(source_address(0x18FECA5B), 0x5B);
    }

    #[test]
    fn decodes_known_signals_only_when_available() {
        let eec1 = [0x00, 0x00, 0x00, 0xE8, 0x03, 0x00, 0xFF, 0xFF];
        let signals = decode_signals(0x0CF00400, &eec1);
        assert_eq!(signals.len(), 1);
        assert!(signals[0].contains("125.000 rpm"));
        assert!(decode_signals(0x0CF00400, &[0, 0, 0, 0xFF, 0xFF]).is_empty());
        let ccvs = [0xFF, 0x00, 0x40]; // 0x4000 / 256 = 64 km/h
        assert!(decode_signals(0x18FEF100, &ccvs)[0].contains("64.00 km/h"));
    }

    #[test]
    fn dm1_fault_decoding_and_lamps() {
        let data = [0x14, 0xFF, 0xBC, 0x01, 0x01, 0x02, 0xFF, 0xFF];
        let faults = decode_dm_faults(&data, data[0]);
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].spn, 444);
        assert_eq!(faults[0].fmi, 1);
        assert_eq!(faults[0].oc, 2);
        assert!(!faults[0].cm);
        assert_eq!(lamp_summary(0x14), "MIL off, red on, amber on, protect off");
        assert!(decode_dm_faults(&[0x14, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF], 0x14).is_empty());
    }
}
