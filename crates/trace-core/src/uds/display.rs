//! One-line display summaries for UDS messages (shared by the CLI and GUI).

use super::decode::DecodedService;
use super::tables;
use super::{MessageKind, UdsMessage};

/// UDS payload as space-separated upper-case hex.
pub fn payload_hex(m: &UdsMessage) -> String {
    m.tp.payload
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_else(|| "-".into())
}

/// One-line summary: `PAYLOAD  | service detail`.
pub fn one_line(m: &UdsMessage) -> String {
    with_payload(m, &payload_hex(m))
}

/// Like [`one_line`], but truncates the payload to `max_payload` bytes
/// (for table rows with limited width).
pub fn one_line_short(m: &UdsMessage, max_payload: usize) -> String {
    let p = &m.tp.payload;
    let payload = if p.len() <= max_payload {
        payload_hex(m)
    } else {
        let head: Vec<String> = p[..max_payload]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        format!("{} … ({} B)", head.join(" "), p.len())
    };
    with_payload(m, &payload)
}

fn with_payload(m: &UdsMessage, payload: &str) -> String {
    let detail = detail_of(m);
    if detail.is_empty() {
        payload.to_string()
    } else {
        format!("{payload}  | {detail}")
    }
}

fn detail_of(m: &UdsMessage) -> String {
    match (&m.kind, &m.decoded) {
        (MessageKind::NegativeResponse, _) => {
            let nrc = m.nrc.unwrap_or(0);
            format!(
                "NRC 0x{nrc:02X} {} (for {})",
                tables::nrc_name(nrc).unwrap_or("unknown"),
                m.requested_sid
                    .map(|s| tables::describe_sid(s))
                    .unwrap_or_else(|| "?".into())
            )
        }
        (_, Some(DecodedService::SessionControl(d))) => {
            if m.kind == MessageKind::Request {
                match d.session {
                    Some(s) => format!("session {s:02X} ({})", tables::session_name(s)),
                    None => "session ?".into(),
                }
            } else {
                format!("P2 {} ms, P2* {}", opt(d.p2_max_ms), opt(d.p2_star_raw))
            }
        }
        (_, Some(DecodedService::EcuReset(d))) => match d.mode {
            Some(mode) => format!("mode {mode:02X} ({})", tables::ecu_reset_name(mode)),
            None => "ECUReset".into(),
        },
        (_, Some(DecodedService::ClearDiagnosticInformation(d))) => match &d.group_of_dtc {
            Some(g) => format!("group {:02X} {:02X} {:02X}", g[0], g[1], g[2]),
            None => "cleared".into(),
        },
        (_, Some(DecodedService::ReadDtcInformation(d))) => {
            let sub = d.sub_function.unwrap_or(0);
            let mut s = format!("sub {sub:02X} {}", tables::read_dtc_sub_name(sub));
            if let Some(mask) = d.status_mask {
                s.push_str(&format!(", mask {mask:02X}"));
            }
            if !d.dtcs.is_empty() {
                s.push_str(&format!(", {} DTC(s)", d.dtcs.len()));
            }
            s
        }
        (_, Some(DecodedService::ReadDataByIdentifier(d))) => {
            if m.kind == MessageKind::Request {
                match d.did {
                    Some(did) => format!("DID 0x{did:04X}"),
                    None => "DID ?".into(),
                }
            } else {
                match &d.value {
                    Some(v) if !v.is_empty() => {
                        let printable = v.iter().all(|b| (0x20..=0x7E).contains(b) || *b == 0);
                        if printable {
                            // trim trailing NUL padding for display
                            let end = v.iter().rposition(|b| *b != 0).map(|p| p + 1).unwrap_or(0);
                            let s: String = v[..end]
                                .iter()
                                .flat_map(|b| (*b as char).escape_default())
                                .collect();
                            format!("value = {s}")
                        } else {
                            format!("value = {}", crate::analysis::hex_bytes(v))
                        }
                    }
                    _ => "value = (empty)".into(),
                }
            }
        }
        (_, Some(DecodedService::WriteDataByIdentifier(d))) => match d.did {
            Some(did) => format!(
                "DID 0x{did:04X} data = {}",
                d.data
                    .as_ref()
                    .map(|v| crate::analysis::hex_bytes(v))
                    .unwrap_or_default()
            ),
            None => "WDBI".into(),
        },
        (_, Some(DecodedService::SecurityAccess(d))) => {
            let sub = d.sub_function.unwrap_or(0);
            let base = tables::security_sub_name(sub);
            if let Some(seed) = &d.seed {
                format!("{base}, seed = {}", crate::analysis::hex_bytes(seed))
            } else if let Some(key) = &d.key {
                format!(
                    "{base}, key = {} ({} bytes)",
                    crate::analysis::hex_bytes(key),
                    key.len()
                )
            } else if m.kind == MessageKind::PositiveResponse && sub % 2 == 0 {
                format!("{base}, key accepted")
            } else {
                base
            }
        }
        (_, Some(DecodedService::RoutineControl(d))) => {
            let sub = d.sub_function.unwrap_or(0);
            let mut s = format!(
                "{} {}",
                tables::routine_sub_name(sub),
                d.routine_id
                    .map(|r| format!("0x{r:04X}"))
                    .unwrap_or_else(|| "?".into())
            );
            if let Some(st) = &d.status_record {
                s.push_str(&format!(", status = {}", crate::analysis::hex_bytes(st)));
            }
            s
        }
        (_, Some(DecodedService::RequestDownload(d))) => {
            if m.kind == MessageKind::Request {
                format!(
                    "addr {} size {}, dfi {}",
                    d.address
                        .map(|a| format!("0x{a:08X}"))
                        .unwrap_or_else(|| "?".into()),
                    d.size
                        .map(|s| format!("0x{s:X}"))
                        .unwrap_or_else(|| "?".into()),
                    opt(d.data_format_identifier)
                )
            } else {
                format!(
                    "maxNumberOfBlockLength = {}",
                    opt(d.max_number_of_block_length)
                )
            }
        }
        (_, Some(DecodedService::TransferData(d))) => {
            if m.kind == MessageKind::Request {
                format!(
                    "block {}, {} data bytes",
                    d.block_sequence_counter
                        .map(|c| format!("0x{c:02X}"))
                        .unwrap_or_else(|| "?".into()),
                    d.data.as_ref().map(|v| v.len()).unwrap_or(0)
                )
            } else {
                format!(
                    "block {} acknowledged",
                    d.block_sequence_counter
                        .map(|c| format!("0x{c:02X}"))
                        .unwrap_or_else(|| "?".into())
                )
            }
        }
        (_, Some(DecodedService::RequestTransferExit(_))) => "exit transfer".into(),
        (_, Some(DecodedService::TesterPresent(d))) => {
            if d.suppress_response == Some(true) {
                "suppressed".into()
            } else {
                String::new()
            }
        }
        (_, Some(DecodedService::Other(d))) => {
            if d.raw.is_empty() {
                String::new()
            } else {
                crate::analysis::hex_bytes(&d.raw)
            }
        }
        _ => String::new(),
    }
}
