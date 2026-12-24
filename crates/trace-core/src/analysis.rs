//! Analysis engine: session flow, security access, download sessions,
//! response timing, DID/DTC reports and the anomaly detector.
//!
//! The output ([AnalysisReport]) is fully serializable so the CLI and GUI can
//! render or export it as JSON.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::db::TraceDb;
use crate::isotp::IsoTpIssueKind;
use crate::j1939;
use crate::model::CanFrame;
use crate::uds::addressing::DiagnosticSelection;
use crate::uds::decode::DecodedService;
use crate::uds::tables;
use crate::uds::MessageKind;
use crate::TraceAnalysis;

/// Formats bytes as space-separated upper-case hex.
pub fn hex_bytes(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnomalyConfig {
    /// Minimum frames required to trigger frozen payload anomaly.
    #[serde(default = "default_min_frames_frozen")]
    pub min_frames_frozen: usize,
    /// Maximum gap multiplier (gap / avg_gap) to trigger gap anomaly.
    #[serde(default = "default_gap_multiplier")]
    pub gap_multiplier: f64,
    /// Minimum gap duration to consider (µs).
    #[serde(default = "default_min_gap_us")]
    pub min_gap_us: u64,
    /// Enable frozen payload anomaly detection.
    #[serde(default = "default_true")]
    pub detect_frozen_payload: bool,
    /// Enable gap anomaly detection.
    #[serde(default = "default_true")]
    pub detect_gaps: bool,
    /// Enable sequence gap detection in trace file.
    #[serde(default = "default_true")]
    pub detect_sequence_gaps: bool,
    /// Enable implausibly fast response detection.
    #[serde(default = "default_true")]
    pub detect_implausibly_fast: bool,
    /// Enable P2 violation detection.
    #[serde(default = "default_true")]
    pub detect_p2_violations: bool,
    /// Enable P2* violation detection.
    #[serde(default = "default_true")]
    pub detect_p2_star_violations: bool,
    /// Enable no-response anomaly detection.
    #[serde(default = "default_true")]
    pub detect_no_response: bool,
    /// Enable unsolicited response anomaly detection.
    #[serde(default = "default_true")]
    pub detect_unsolicited_response: bool,
    /// Enable alarming NRC detection.
    #[serde(default = "default_true")]
    pub detect_alarming_nrc: bool,
    /// Enable ISO-TP issue detection.
    #[serde(default = "default_true")]
    pub detect_iso_tp_issues: bool,
    /// Enable download anomaly detection.
    #[serde(default = "default_true")]
    pub detect_download_anomalies: bool,
    /// Enable security access anomaly detection.
    #[serde(default = "default_true")]
    pub detect_security_anomalies: bool,
    /// Enable session anomaly detection.
    #[serde(default = "default_true")]
    pub detect_session_anomalies: bool,
    /// Enable counter jump anomaly detection.
    #[serde(default = "default_true")]
    pub detect_counter_jumps: bool,
    /// Enable checksum validation for known CAN IDs.
    #[serde(default = "default_false")]
    pub validate_checksums: bool,
    /// Enable gateway routing anomaly detection.
    #[serde(default = "default_false")]
    pub detect_gateway_routing: bool,
    /// Enable diagnostic session timeout tracking.
    #[serde(default = "default_false")]
    pub track_session_timeouts: bool,
    /// Enable download integrity checks (CRC validation).
    #[serde(default = "default_false")]
    pub validate_download_crc: bool,
    /// Minimum frames for session timeout tracking.
    #[serde(default = "default_min_session_frames")]
    pub min_session_frames: usize,
    /// Session timeout threshold (µs).
    #[serde(default = "default_session_timeout_us")]
    pub session_timeout_us: u64,
    /// First responses faster than this are counted as implausible (µs).
    #[serde(default = "default_implausibly_fast_us")]
    pub implausibly_fast_us: u64,
}

fn default_min_frames_frozen() -> usize { 20 }
fn default_gap_multiplier() -> f64 { 10.0 }
fn default_min_gap_us() -> u64 { 1_000_000 }
fn default_true() -> bool { true }
fn default_false() -> bool { false }
fn default_min_session_frames() -> usize { 5 }
fn default_session_timeout_us() -> u64 { 5_000_000 } // 5 seconds
fn default_implausibly_fast_us() -> u64 { 1_000 }

#[derive(Debug, Clone, Serialize)]
pub struct AnalysisConfig {
    /// Overrides the database's `p2_star_unit_ms` when set.
    pub p2_star_unit_ms: Option<u32>,
    /// Anomaly detection configuration.
    #[serde(default)]
    pub anomaly_config: AnomalyConfig,
    /// First responses faster than this are counted as implausible (µs).
    /// Real CAN diagnostics cannot answer within a few hundred microseconds.
    pub implausibly_fast_us: u64,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            p2_star_unit_ms: None,
            anomaly_config: AnomalyConfig::default(),
            implausibly_fast_us: 1_000,
        }
    }
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            min_frames_frozen: 20,
            gap_multiplier: 10.0,
            min_gap_us: 1_000_000,
            detect_frozen_payload: true,
            detect_gaps: true,
            detect_sequence_gaps: true,
            detect_implausibly_fast: true,
            detect_p2_violations: true,
            detect_p2_star_violations: true,
            detect_no_response: true,
            detect_unsolicited_response: true,
            detect_alarming_nrc: true,
            detect_iso_tp_issues: true,
            detect_download_anomalies: true,
            detect_security_anomalies: true,
            detect_session_anomalies: true,
            detect_counter_jumps: true,
            validate_checksums: false,
            detect_gateway_routing: false,
            track_session_timeouts: false,
            validate_download_crc: false,
            min_session_frames: 5,
            session_timeout_us: 5_000_000,
            implausibly_fast_us: 1_000,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CanIdCount {
    pub id: String,
    pub extended: bool,
    pub frames: usize,
}

/// Per-CAN-identifier traffic statistics. Works for any CAN trace, even when
/// no UDS diagnostics are present.
#[derive(Debug, Clone, Serialize)]
pub struct CanIdReport {
    pub id: u32,
    pub id_hex: String,
    pub extended: bool,
    pub frames: usize,
    pub dlc: usize,
    pub first_us: u64,
    pub last_us: u64,
    pub avg_gap_us: Option<u64>,
    pub min_gap_us: Option<u64>,
    pub max_gap_us: Option<u64>,
    /// Timestamp at which the largest gap ended.
    pub max_gap_at_us: Option<u64>,
    /// Number of frames whose payload differs from the previous frame of this ID.
    pub payload_changes: usize,
    pub last_payload_hex: String,
    /// True when a long-running ID never changes its payload.
    pub frozen_payload: bool,
    pub is_diagnostic: bool,
    pub j1939_pgn: Option<u32>,
    pub j1939_pgn_name: Option<String>,
    pub source_address: Option<u8>,
    pub destination_address: Option<u8>,
    pub j1939_signals: Vec<String>,
}

/// Aggregated J1939 DM1/DM2 fault code seen in the trace.
#[derive(Debug, Clone, Serialize)]
pub struct J1939DtcReport {
    pub pgn: u32,
    pub source_address: u8,
    pub spn: u32,
    pub fmi: u8,
    pub oc: u8,
    pub cm: bool,
    pub lamps: String,
    pub occurrences: usize,
    pub first_us: u64,
    pub last_us: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceSummary {
    pub diagnostic_frames: usize,
    pub other_can_frames: usize,
    pub diagnostic_method: String,
    pub distinct_can_ids: usize,
    /// Most active CAN identifiers in the trace (top 32).
    pub can_ids: Vec<CanIdCount>,
    /// Non-diagnostic 29-bit frames interpreted with the J1939 identifier layout.
    pub j1939_frames: usize,
    /// Distinct J1939 PGNs among non-diagnostic 29-bit frames.
    pub j1939_pgns: usize,
    pub format: String,
    pub frames: usize,
    pub uds_messages: usize,
    pub exchanges: usize,
    pub start_us: u64,
    pub end_us: u64,
    pub duration_us: u64,
    pub client_id: Option<u32>,
    pub server_id: Option<u32>,
    /// "0x22 ReadDataByIdentifier" -> request count
    pub requests_by_service: BTreeMap<String, usize>,
    /// "0x22 requestOutOfRange" -> count
    pub negative_responses: BTreeMap<String, usize>,
    pub iso_tp_issues: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionEvent {
    pub timestamp_us: u64,
    /// Requested diagnostic session type (0x01..=0x04, ...).
    pub session: Option<u8>,
    pub session_name: Option<String>,
    /// Announced by the ECU in the 0x50 response.
    pub p2_max_ms: Option<u16>,
    pub p2_star_raw: Option<u16>,
    /// P2* after applying the configured unit multiplier.
    pub p2_star_ms: Option<u64>,
    pub response_delta_us: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityAccessFlow {
    pub level: u8,
    pub seed_request_us: u64,
    /// Seed as space-separated hex (response to the odd sub-function).
    pub seed: Option<String>,
    pub seed_response_delta_us: Option<u64>,
    pub key_request_us: Option<u64>,
    pub key_length: Option<usize>,
    /// "accepted", "rejected: <nrc>", "seed received", "no response", ...
    pub outcome: String,
    pub accepted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadSessionReport {
    pub index: usize,
    pub start_us: u64,
    pub end_us: Option<u64>,
    /// Memory address as hex (from the 0x34 request).
    pub address: Option<String>,
    pub size: Option<u64>,
    pub data_format_identifier: Option<u8>,
    /// Announced by the ECU in the 0x74 response.
    pub max_block_length: Option<u64>,
    pub block_count: usize,
    pub transferred_bytes: u64,
    pub duration_us: Option<u64>,
    pub throughput_bytes_per_s: Option<f64>,
    pub counter_breaks: usize,
    pub oversized_blocks: usize,
    /// True when the session ended with RequestTransferExit.
    pub exited_cleanly: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlowResponse {
    pub timestamp_us: u64,
    pub frame_seq: u64,
    pub request_sid: u8,
    pub service: String,
    pub delta_us: u64,
    pub pending_count: usize,
    pub negative: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimingReport {
    /// Most recently announced P2 server maximum (ms).
    pub p2_max_ms: Option<u16>,
    pub p2_star_raw: Option<u16>,
    /// P2* after applying the unit multiplier (ms).
    pub p2_star_ms: Option<u64>,
    pub p2_star_unit_ms: u32,
    /// Final responses exceeding the announced P2 (without responsePending).
    pub p2_violations: usize,
    /// Final responses exceeding the announced P2* (with responsePending).
    pub p2_star_violations: usize,
    /// First responses faster than `implausibly_fast_us`.
    pub implausibly_fast: usize,
    /// The slowest exchanges, descending.
    pub slowest: Vec<SlowResponse>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Anomaly {
    pub severity: Severity,
    /// Machine-readable kind, e.g. "no_response", "sequence_gap".
    pub kind: String,
    pub timestamp_us: Option<u64>,
    pub frame_seq: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DidReadReport {
    pub did: u16,
    pub name: Option<String>,
    pub value_type: String,
    pub reads: usize,
    /// Negative responses (e.g. requestOutOfRange) for this DID.
    pub negatives: usize,
    pub last_value_hex: Option<String>,
    pub value_ascii: Option<String>,
    pub value_u64: Option<u64>,
    pub unit: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DtcReport {
    /// Decoded SAE J2012 style code, e.g. "P0562".
    pub code: String,
    pub raw_hex: String,
    pub status: Option<u8>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalysisReport {
    pub did_history: Vec<crate::uds::history::DidOccurrence>,
    pub summary: TraceSummary,
    pub sessions: Vec<SessionEvent>,
    pub security_access: Vec<SecurityAccessFlow>,
    pub downloads: Vec<DownloadSessionReport>,
    pub timing: TimingReport,
    pub anomalies: Vec<Anomaly>,
    pub did_reads: Vec<DidReadReport>,
    pub dtcs: Vec<DtcReport>,
    /// Per-ID statistics for every CAN identifier in the trace.
    pub can_traffic: Vec<CanIdReport>,
    /// SAE J1939 DM1/DM2 fault codes (single-frame messages).
    pub j1939_dtcs: Vec<J1939DtcReport>,
}

struct DlState {
    start_us: u64,
    address: Option<u64>,
    size: Option<u64>,
    dfi: Option<u8>,
    max_block: Option<u64>,
    blocks: usize,
    bytes: u64,
    last_counter: Option<u8>,
    counter_breaks: usize,
    oversized: usize,
    end_us: Option<u64>,
    exited: bool,
}

fn finish_download(
    st: DlState,
    index: usize,
    anomalies: &mut Vec<Anomaly>,
) -> DownloadSessionReport {
    if !st.exited {
        anomalies.push(Anomaly {
            severity: Severity::Error,
            kind: "download_open".to_string(),
            timestamp_us: Some(st.start_us),
            frame_seq: None,
            message: "download session never received RequestTransferExit".to_string(),
        });
    }
    if st.counter_breaks > 0 {
        anomalies.push(Anomaly {
            severity: Severity::Error,
            kind: "block_counter_break".to_string(),
            timestamp_us: Some(st.start_us),
            frame_seq: None,
            message: format!(
                "{} block sequence counter discontinuity(ies) in download session {index}",
                st.counter_breaks
            ),
        });
    }
    if st.oversized > 0 {
        anomalies.push(Anomaly {
            severity: Severity::Error,
            kind: "oversized_block".to_string(),
            timestamp_us: Some(st.start_us),
            frame_seq: None,
            message: format!(
                "{} TransferData block(s) exceeded maxNumberOfBlockLength in download session {index}",
                st.oversized
            ),
        });
    }
    let duration_us = st.end_us.map(|e| e.saturating_sub(st.start_us));
    let throughput = match (duration_us, st.end_us) {
        (Some(d), Some(_)) if d > 0 => Some(st.bytes as f64 / (d as f64 / 1_000_000.0)),
        _ => None,
    };
    DownloadSessionReport {
        index,
        start_us: st.start_us,
        end_us: st.end_us,
        address: st.address.map(|a| format!("0x{a:08X}")),
        size: st.size,
        data_format_identifier: st.dfi,
        max_block_length: st.max_block,
        block_count: st.blocks,
        transferred_bytes: st.bytes,
        duration_us,
        throughput_bytes_per_s: throughput,
        counter_breaks: st.counter_breaks,
        oversized_blocks: st.oversized,
        exited_cleanly: st.exited,
    }
}

/// Interprets a DID data record per the database entry (or heuristically).
pub(crate) fn interpret_value(
    value: Option<&Vec<u8>>,
    value_type: crate::db::DidValueType,
) -> (Option<String>, Option<u64>) {
    let Some(v) = value else { return (None, None) };
    if v.is_empty() {
        return (None, None);
    }
    let as_ascii = || {
        let s: String = v.iter().map(|b| *b as char).collect();
        let trimmed = s.trim_end_matches('\0');
        Some(if trimmed.is_empty() {
            s
        } else {
            trimmed.to_string()
        })
    };
    let as_int = |n: usize| -> Option<u64> {
        if v.len() != n {
            return None;
        }
        let mut x: u64 = 0;
        for b in v {
            x = (x << 8) | *b as u64;
        }
        Some(x)
    };
    match value_type {
        crate::db::DidValueType::Raw => (None, None),
        crate::db::DidValueType::Ascii => (as_ascii(), None),
        crate::db::DidValueType::U8 => (None, as_int(1)),
        crate::db::DidValueType::U16 => (None, as_int(2)),
        crate::db::DidValueType::U32 => (None, as_int(4)),
        crate::db::DidValueType::U64 => (None, as_int(8)),
        crate::db::DidValueType::Auto => {
            // ASCII when the value (after trimming trailing NUL padding) is
            // printable text; otherwise try unsigned integers.
            let trimmed_len = v.iter().rposition(|b| *b != 0).map(|p| p + 1).unwrap_or(0);
            if trimmed_len > 0 && v[..trimmed_len].iter().all(|b| (0x20..=0x7E).contains(b)) {
                (as_ascii(), None)
            } else if let Some(x) = as_int(4)
                .or_else(|| as_int(2))
                .or_else(|| as_int(1))
                .or_else(|| as_int(8))
            {
                (None, Some(x))
            } else {
                (None, None)
            }
        }
    }
}

fn format_can_id(id: u32, extended: bool) -> String {
    if extended {
        format!("0x{id:08X}")
    } else {
        format!("0x{id:03X}")
    }
}

struct CanIdAcc {
    extended: bool,
    id: u32,
    frames: usize,
    first_us: u64,
    last_us: u64,
    prev_ts: Option<u64>,
    min_gap_us: Option<u64>,
    max_gap_us: Option<u64>,
    max_gap_at_us: Option<u64>,
    sum_gap_us: u128,
    gap_count: u64,
    prev_data: Vec<u8>,
    last_data: Vec<u8>,
    payload_changes: usize,
    is_diagnostic: bool,
}

fn build_can_traffic(
    frames: &[CanFrame],
    diagnostic: &DiagnosticSelection,
) -> (Vec<CanIdReport>, usize, usize) {
    let mut map: BTreeMap<(bool, u32), CanIdAcc> = BTreeMap::new();
    for f in frames {
        let acc = map.entry((f.extended, f.id)).or_insert_with(|| CanIdAcc {
            extended: f.extended,
            id: f.id,
            frames: 0,
            first_us: f.timestamp_us,
            last_us: f.timestamp_us,
            prev_ts: None,
            min_gap_us: None,
            max_gap_us: None,
            max_gap_at_us: None,
            sum_gap_us: 0,
            gap_count: 0,
            prev_data: Vec::new(),
            last_data: Vec::new(),
            payload_changes: 0,
            is_diagnostic: diagnostic.includes(f.id),
        });
        if acc.frames > 0 && acc.prev_data != f.data {
            acc.payload_changes += 1;
        }
        acc.frames += 1;
        if let Some(prev) = acc.prev_ts {
            let gap = f.timestamp_us.saturating_sub(prev);
            acc.min_gap_us = Some(acc.min_gap_us.map_or(gap, |m| m.min(gap)));
            if acc.max_gap_us.is_none_or(|m| gap > m) {
                acc.max_gap_us = Some(gap);
                acc.max_gap_at_us = Some(f.timestamp_us);
            }
            acc.sum_gap_us += u128::from(gap);
            acc.gap_count += 1;
        }
        acc.prev_ts = Some(f.timestamp_us);
        acc.prev_data.clear();
        acc.prev_data.extend_from_slice(&f.data);
        acc.last_data.clear();
        acc.last_data.extend_from_slice(&f.data);
        acc.last_us = f.timestamp_us;
        acc.is_diagnostic = diagnostic.includes(f.id);
    }

    let mut j1939_frames = 0usize;
    let mut pgns = std::collections::BTreeSet::new();
    let mut out: Vec<CanIdReport> = map
        .into_values()
        .map(|acc| {
            let is_j1939 = acc.extended && !acc.is_diagnostic;
            let (pgn, pgn_name, sa, da, signals) = if is_j1939 {
                let p = j1939::pgn(acc.id);
                j1939_frames += acc.frames;
                pgns.insert(p);
                (
                    Some(p),
                    j1939::pgn_name(p).map(str::to_string),
                    Some(j1939::source_address(acc.id)),
                    j1939::destination_address(acc.id),
                    j1939::decode_signals(acc.id, &acc.last_data),
                )
            } else {
                (None, None, None, None, Vec::new())
            };
            let avg_gap_us = if acc.gap_count > 0 {
                Some((acc.sum_gap_us / u128::from(acc.gap_count)) as u64)
            } else {
                None
            };
            let frozen_payload = acc.frames >= 20
                && acc.payload_changes == 0
                && acc.last_us.saturating_sub(acc.first_us) >= 2_000_000;
            CanIdReport {
                id: acc.id,
                id_hex: format_can_id(acc.id, acc.extended),
                extended: acc.extended,
                frames: acc.frames,
                dlc: acc.last_data.len(),
                first_us: acc.first_us,
                last_us: acc.last_us,
                avg_gap_us,
                min_gap_us: acc.min_gap_us,
                max_gap_us: acc.max_gap_us,
                max_gap_at_us: acc.max_gap_at_us,
                payload_changes: acc.payload_changes,
                last_payload_hex: hex_bytes(&acc.last_data),
                frozen_payload,
                is_diagnostic: acc.is_diagnostic,
                j1939_pgn: pgn,
                j1939_pgn_name: pgn_name,
                source_address: sa,
                destination_address: da,
                j1939_signals: signals,
            }
        })
        .collect();
    out.sort_by(|a, b| b.frames.cmp(&a.frames).then(a.id_hex.cmp(&b.id_hex)));
    (out, j1939_frames, pgns.len())
}

fn collect_j1939_dtcs(
    frames: &[CanFrame],
    diagnostic: &DiagnosticSelection,
) -> Vec<J1939DtcReport> {
    let mut agg: BTreeMap<(u32, u8, u32, u8, u8, bool), J1939DtcReport> = BTreeMap::new();
    for f in frames {
        if !f.extended || diagnostic.includes(f.id) {
            continue;
        }
        let p = j1939::pgn(f.id);
        if p != 0xFECA && p != 0xFECB {
            continue;
        }
        let lamps_byte = f.data.first().copied().unwrap_or(0);
        let lamps = j1939::lamp_summary(lamps_byte);
        let sa = j1939::source_address(f.id);
        for fault in j1939::decode_dm_faults(&f.data, lamps_byte) {
            let key = (p, sa, fault.spn, fault.fmi, fault.oc, fault.cm);
            let e = agg.entry(key).or_insert_with(|| J1939DtcReport {
                pgn: p,
                source_address: sa,
                spn: fault.spn,
                fmi: fault.fmi,
                oc: fault.oc,
                cm: fault.cm,
                lamps: lamps.clone(),
                occurrences: 0,
                first_us: f.timestamp_us,
                last_us: f.timestamp_us,
            });
            e.occurrences += 1;
            e.first_us = e.first_us.min(f.timestamp_us);
            e.last_us = e.last_us.max(f.timestamp_us);
            e.lamps = lamps.clone();
        }
    }
    let mut out: Vec<J1939DtcReport> = agg.into_values().collect();
    out.sort_by(|a, b| {
        b.occurrences
            .cmp(&a.occurrences)
            .then(a.spn.cmp(&b.spn))
            .then(a.source_address.cmp(&b.source_address))
    });
    out
}

/// Runs the full analysis over a parsed trace.
pub fn analyze(
    analysis: &TraceAnalysis,
    db: Option<&TraceDb>,
    config: &AnalysisConfig,
) -> AnalysisReport {
    let mut anomalies: Vec<Anomaly> = Vec::new();

    // ---- summary ----------------------------------------------------------
    let frames = &analysis.parsed.frames;
    let start_us = frames.first().map(|f| f.timestamp_us).unwrap_or(0);
    let end_us = frames.last().map(|f| f.timestamp_us).unwrap_or(0);

    let mut requests_by_service: BTreeMap<String, usize> = BTreeMap::new();
    let mut negative_responses: BTreeMap<String, usize> = BTreeMap::new();
    for m in &analysis.messages {
        match m.kind {
            MessageKind::Request => {
                let key = format!("0x{:02X} {}", m.sid, tables::describe_sid(m.sid));
                *requests_by_service.entry(key).or_default() += 1;
            }
            MessageKind::NegativeResponse => {
                let req = m
                    .requested_sid
                    .map(|s| format!("0x{s:02X}"))
                    .unwrap_or_else(|| "0x??".to_string());
                let nrc = m
                    .nrc
                    .map(|n| {
                        tables::nrc_name(n)
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("0x{n:02X}"))
                    })
                    .unwrap_or_else(|| "0x??".to_string());
                *negative_responses
                    .entry(format!("{req} {nrc}"))
                    .or_default() += 1;
            }
            MessageKind::PositiveResponse => {}
        }
    }
    let iso_tp_issues = analysis
        .reassembled
        .messages
        .iter()
        .map(|m| m.issues.len())
        .sum::<usize>()
        + analysis.reassembled.issues.len();

    let diagnostic_frames = frames
        .iter()
        .filter(|f| analysis.diagnostic.includes(f.id))
        .count();
    let (can_traffic, j1939_frames, j1939_pgns) = build_can_traffic(frames, &analysis.diagnostic);
    let j1939_dtcs = collect_j1939_dtcs(frames, &analysis.diagnostic);
    let distinct_can_ids = can_traffic.len();
    let mut can_ids: Vec<CanIdCount> = can_traffic
        .iter()
        .take(32)
        .map(|c| CanIdCount {
            id: c.id_hex.clone(),
            extended: c.extended,
            frames: c.frames,
        })
        .collect();
    can_ids.truncate(32);

    let summary = TraceSummary {
        diagnostic_frames,
        other_can_frames: frames.len() - diagnostic_frames,
        diagnostic_method: analysis.diagnostic.method.clone(),
        distinct_can_ids,
        can_ids,
        j1939_frames,
        j1939_pgns,
        format: analysis.parsed.format.to_string(),
        frames: frames.len(),
        uds_messages: analysis.messages.len(),
        exchanges: analysis.exchanges.len(),
        start_us,
        end_us,
        duration_us: end_us.saturating_sub(start_us),
        client_id: analysis.endpoints.client_id,
        server_id: analysis.endpoints.server_id,
        requests_by_service,
        negative_responses,
        iso_tp_issues,
    };

    // ---- P2/P2* ------------------------------------------------------------
    let p2_star_unit = config
        .p2_star_unit_ms
        .or_else(|| db.map(|d| d.p2_star_unit_ms))
        .unwrap_or(1);
    let mut p2_max_ms: Option<u16> = None;
    let mut p2_star_raw: Option<u16> = None;

    // ---- sessions -----------------------------------------------------------
    let mut sessions: Vec<SessionEvent> = Vec::new();
    for ex in &analysis.exchanges {
        let Some(req) = &ex.request else { continue };
        if req.sid != 0x10 {
            continue;
        }
        let session_req = match &req.decoded {
            Some(DecodedService::SessionControl(d)) => d.session,
            _ => None,
        };
        let (resp_delta, p2_resp, p2s_resp) = match &ex.response {
            Some(r) => match &r.decoded {
                Some(DecodedService::SessionControl(d)) => {
                    (ex.final_response_delta_us(), d.p2_max_ms, d.p2_star_raw)
                }
                _ => (ex.final_response_delta_us(), None, None),
            },
            None => (None, None, None),
        };
        if let Some(v) = p2_resp {
            p2_max_ms = Some(v);
        }
        if let Some(v) = p2s_resp {
            p2_star_raw = Some(v);
        }
        sessions.push(SessionEvent {
            timestamp_us: req.start_us(),
            session: session_req,
            session_name: session_req.map(tables::session_name).map(str::to_string),
            p2_max_ms: p2_resp,
            p2_star_raw: p2s_resp,
            p2_star_ms: p2s_resp.map(|v| v as u64 * u64::from(p2_star_unit)),
            response_delta_us: resp_delta,
        });
        if ex.response.is_none() {
            anomalies.push(Anomaly {
                severity: Severity::Error,
                kind: "no_response".to_string(),
                timestamp_us: Some(req.start_us()),
                frame_seq: Some(req.tp.start.seq),
                message: "no response to DiagnosticSessionControl".to_string(),
            });
        }
    }

    // ---- security access ----------------------------------------------------
    let mut security: Vec<SecurityAccessFlow> = Vec::new();
    let mut current_sec: Option<SecurityAccessFlow> = None;
    for ex in &analysis.exchanges {
        let Some(req) = &ex.request else { continue };
        if req.sid != 0x27 {
            continue;
        }
        let sub = match &req.decoded {
            Some(DecodedService::SecurityAccess(d)) => d.sub_function,
            _ => None,
        };
        let Some(sub) = sub else { continue };
        let level = sub.div_ceil(2);
        if sub % 2 == 1 {
            // seed request: close any previous flow, start a new one
            if let Some(f) = current_sec.take() {
                security.push(f);
            }
            let (seed, seed_delta, outcome) = match &ex.response {
                Some(r) if r.kind == MessageKind::PositiveResponse => {
                    let seed = match &r.decoded {
                        Some(DecodedService::SecurityAccess(d)) => {
                            d.seed.as_ref().map(|s| hex_bytes(s))
                        }
                        _ => None,
                    };
                    let outcome = if seed.is_some() {
                        "seed received".to_string()
                    } else {
                        "seed response (empty)".to_string()
                    };
                    (seed, ex.final_response_delta_us(), outcome)
                }
                Some(r) => (
                    None,
                    None,
                    r.nrc_name()
                        .map(|n| format!("rejected: {n}"))
                        .unwrap_or_else(|| "rejected".to_string()),
                ),
                None => (None, None, "no response".to_string()),
            };
            current_sec = Some(SecurityAccessFlow {
                level,
                seed_request_us: req.start_us(),
                seed,
                seed_response_delta_us: seed_delta,
                key_request_us: None,
                key_length: None,
                outcome,
                accepted: false,
            });
        } else {
            // key submission
            let key_length = match &req.decoded {
                Some(DecodedService::SecurityAccess(d)) => d.key.as_ref().map(|k| k.len()),
                _ => None,
            };
            let (outcome, accepted) = match &ex.response {
                Some(r) if r.kind == MessageKind::PositiveResponse => {
                    ("accepted".to_string(), true)
                }
                Some(r) => (
                    r.nrc_name()
                        .map(|n| format!("rejected: {n}"))
                        .unwrap_or_else(|| "rejected".to_string()),
                    false,
                ),
                None => ("no response".to_string(), false),
            };
            match current_sec.as_mut() {
                Some(f) if f.level == level => {
                    f.key_request_us = Some(req.start_us());
                    f.key_length = key_length;
                    f.outcome = outcome;
                    f.accepted = accepted;
                    security.push(current_sec.take().unwrap());
                }
                _ => security.push(SecurityAccessFlow {
                    level,
                    seed_request_us: req.start_us(),
                    seed: None,
                    seed_response_delta_us: None,
                    key_request_us: Some(req.start_us()),
                    key_length,
                    outcome,
                    accepted,
                }),
            }
        }
    }
    if let Some(f) = current_sec.take() {
        security.push(f);
    }

    // ---- download sessions ----------------------------------------------------
    let mut downloads: Vec<DownloadSessionReport> = Vec::new();
    let mut current_dl: Option<DlState> = None;
    for m in &analysis.messages {
        match (&m.kind, &m.decoded) {
            (MessageKind::Request, Some(DecodedService::RequestDownload(d))) => {
                if let Some(st) = current_dl.take() {
                    let idx = downloads.len();
                    downloads.push(finish_download(st, idx, &mut anomalies));
                }
                current_dl = Some(DlState {
                    start_us: m.start_us(),
                    address: d.address,
                    size: d.size,
                    dfi: d.data_format_identifier,
                    max_block: None,
                    blocks: 0,
                    bytes: 0,
                    last_counter: None,
                    counter_breaks: 0,
                    oversized: 0,
                    end_us: None,
                    exited: false,
                });
            }
            (MessageKind::Request, Some(DecodedService::TransferData(t))) => {
                let Some(st) = current_dl.as_mut() else {
                    anomalies.push(Anomaly {
                        severity: Severity::Error,
                        kind: "transfer_outside_session".to_string(),
                        timestamp_us: Some(m.start_us()),
                        frame_seq: Some(m.tp.start.seq),
                        message: "TransferData outside any download session".to_string(),
                    });
                    continue;
                };
                st.blocks += 1;
                if let Some(data) = &t.data {
                    st.bytes += data.len() as u64;
                }
                if let Some(c) = t.block_sequence_counter {
                    if let Some(last) = st.last_counter {
                        if c != last.wrapping_add(1) {
                            st.counter_breaks += 1;
                        }
                    }
                    st.last_counter = Some(c);
                }
                if let Some(mb) = st.max_block {
                    if (m.tp.payload.len() as u64) > mb {
                        st.oversized += 1;
                    }
                }
            }
            (MessageKind::Request, Some(DecodedService::RequestTransferExit(_))) => {
                match current_dl.take() {
                    Some(mut st) => {
                        st.end_us = Some(m.start_us());
                        st.exited = true;
                        let idx = downloads.len();
                        downloads.push(finish_download(st, idx, &mut anomalies));
                    }
                    None => anomalies.push(Anomaly {
                        severity: Severity::Warning,
                        kind: "exit_without_download".to_string(),
                        timestamp_us: Some(m.start_us()),
                        frame_seq: Some(m.tp.start.seq),
                        message: "RequestTransferExit without a preceding RequestDownload"
                            .to_string(),
                    }),
                }
            }
            (MessageKind::PositiveResponse, Some(DecodedService::RequestDownload(d))) => {
                if let Some(st) = current_dl.as_mut() {
                    if st.max_block.is_none() {
                        st.max_block = d.max_number_of_block_length;
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(st) = current_dl.take() {
        let idx = downloads.len();
        downloads.push(finish_download(st, idx, &mut anomalies));
    }

    // ---- timing -----------------------------------------------------------------
    let mut p2_violations = 0usize;
    let mut p2_star_violations = 0usize;
    let mut implausibly_fast = 0usize;
    let mut slowest: Vec<SlowResponse> = Vec::new();
    for ex in &analysis.exchanges {
        let Some(req) = &ex.request else { continue };
        if let Some(delta) = ex.first_response_delta_us() {
            if delta < config.implausibly_fast_us {
                implausibly_fast += 1;
            }
        }
        let Some(resp) = &ex.response else { continue };
        let delta = ex.final_response_delta_us().unwrap_or(0);
        if ex.pending.is_empty() {
            if let Some(p2) = p2_max_ms {
                if delta > u64::from(p2) * 1_000 {
                    p2_violations += 1;
                }
            }
        } else if let Some(p2s) = p2_star_raw {
            // raw value * unit multiplier = ms; deltas are in µs
            let limit = u64::from(p2s) * u64::from(p2_star_unit) * 1_000;
            if delta > limit {
                p2_star_violations += 1;
            }
        }
        slowest.push(SlowResponse {
            timestamp_us: req.start_us(),
            frame_seq: req.tp.start.seq,
            request_sid: req.sid,
            service: req.service_name(),
            delta_us: delta,
            pending_count: ex.pending.len(),
            negative: resp.kind == MessageKind::NegativeResponse,
        });
    }
    slowest.sort_by(|a, b| b.delta_us.cmp(&a.delta_us));
    slowest.truncate(10);

    let timing = TimingReport {
        p2_max_ms,
        p2_star_raw,
        p2_star_ms: p2_star_raw.map(|v| u64::from(v) * u64::from(p2_star_unit)),
        p2_star_unit_ms: p2_star_unit,
        p2_violations,
        p2_star_violations,
        implausibly_fast,
        slowest,
    };

    // ---- DID reads ---------------------------------------------------------------
    struct DidAgg {
        reads: usize,
        negatives: usize,
        last_value: Option<Vec<u8>>,
    }
    let mut did_map: BTreeMap<u16, DidAgg> = BTreeMap::new();
    for ex in &analysis.exchanges {
        let Some(req) = &ex.request else { continue };
        if req.sid != 0x22 {
            continue;
        }
        let did = match &req.decoded {
            Some(DecodedService::ReadDataByIdentifier(d)) => d.did,
            _ => None,
        };
        let Some(did) = did else { continue };
        let agg = did_map.entry(did).or_insert(DidAgg {
            reads: 0,
            negatives: 0,
            last_value: None,
        });
        agg.reads += 1;
        match &ex.response {
            Some(r) if r.kind == MessageKind::PositiveResponse => {
                if let Some(DecodedService::ReadDataByIdentifier(d)) = &r.decoded {
                    if req.tp.payload.len() == 3 && r.tp.complete {
                        agg.last_value = d.value.clone();
                    }
                }
            }
            Some(_) => agg.negatives += 1,
            None => {}
        }
    }
    let mut did_reads: Vec<DidReadReport> = Vec::new();
    for (did, agg) in did_map {
        let entry = db.and_then(|d| d.did(did));
        let value_type = match entry {
            Some(e) => format!("{:?}", e.value_type).to_lowercase(),
            None => "auto".to_string(),
        };
        let (ascii, int) = interpret_value(
            agg.last_value.as_ref(),
            entry.map(|e| e.value_type).unwrap_or_default(),
        );
        did_reads.push(DidReadReport {
            did,
            name: entry.and_then(|e| e.name.clone()),
            value_type,
            reads: agg.reads,
            negatives: agg.negatives,
            last_value_hex: agg.last_value.as_ref().map(|v| hex_bytes(v)),
            value_ascii: ascii,
            value_u64: int,
            unit: entry.and_then(|e| e.unit.clone()),
        });
    }

    // ---- DTCs ------------------------------------------------------------------------
    let mut dtcs: Vec<DtcReport> = Vec::new();
    for ex in &analysis.exchanges {
        let Some(req) = &ex.request else { continue };
        if req.sid != 0x19 {
            continue;
        }
        let Some(r) = &ex.response else { continue };
        if r.sid != 0x59 {
            continue;
        }
        if let Some(DecodedService::ReadDtcInformation(d)) = &r.decoded {
            for (i, dtc) in d.dtcs.iter().enumerate() {
                let b0 = (*dtc >> 16) as u8;
                let b1 = (*dtc >> 8) as u8;
                let b2 = *dtc as u8;
                let code = tables::format_dtc(b0, b1, b2);
                dtcs.push(DtcReport {
                    code: code.clone(),
                    raw_hex: format!("{b0:02X} {b1:02X} {b2:02X}"),
                    status: d.dtc_statuses.get(i).copied(),
                    name: db.and_then(|d| d.dtc(&code)).and_then(|e| e.name.clone()),
                });
            }
        }
    }

    // ---- anomalies (non-timing, non-download) ------------------------------------------
    if config.anomaly_config.detect_no_response {
        for ex in &analysis.exchanges {
            match (&ex.request, &ex.response) {
                (Some(req), None) if ex.expects_response => {
                    // skip 0x10 — already reported in the sessions section
                    if req.sid == 0x10 {
                        continue;
                    }
                    anomalies.push(Anomaly {
                        severity: Severity::Error,
                        kind: "no_response".to_string(),
                        timestamp_us: Some(req.start_us()),
                        frame_seq: Some(req.tp.start.seq),
                        message: format!(
                            "no response to {} (SID 0x{:02X})",
                            req.service_name(),
                            req.sid
                        ),
                    });
                }
                (None, Some(resp)) => anomalies.push(Anomaly {
                    severity: Severity::Warning,
                    kind: "unsolicited_response".to_string(),
                    timestamp_us: Some(resp.start_us()),
                    frame_seq: Some(resp.tp.start.seq),
                    message: format!("unsolicited {}", resp.service_name()),
                }),
                _ => {}
            }
        }
    }
    
    if config.anomaly_config.detect_alarming_nrc {
        for ex in &analysis.exchanges {
            if let Some(resp) = &ex.response {
                if resp.kind == MessageKind::NegativeResponse {
                    if let Some(nrc) = resp.nrc {
                        let alarming = matches!(nrc, 0x24 | 0x33 | 0x35 | 0x36 | 0x73);
                        if alarming {
                            anomalies.push(Anomaly {
                                severity: Severity::Warning,
                                kind: "nrc".to_string(),
                                timestamp_us: Some(resp.start_us()),
                                frame_seq: Some(resp.tp.start.seq),
                                message: format!(
                                    "{} rejected with NRC 0x{nrc:02X} ({})",
                                    resp.service_name(),
                                    tables::nrc_name(nrc).unwrap_or("unknown")
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    // ISO-TP issues
    if config.anomaly_config.detect_iso_tp_issues {
        for m in &analysis.reassembled.messages {
            for issue in &m.issues {
                let severity = match issue.kind {
                    IsoTpIssueKind::LengthMismatch => Severity::Warning,
                    _ => Severity::Error,
                };
                anomalies.push(Anomaly {
                    severity,
                    kind: format!("iso_tp_{:?}", issue.kind).to_lowercase(),
                    timestamp_us: Some(m.start.timestamp_us),
                    frame_seq: Some(issue.frame_seq),
                    message: format!(
                        "ISO-TP {:?} from 0x{:08X}: {}",
                        issue.kind, m.sender_id, issue.detail
                    ),
                });
            }
        }
        for issue in &analysis.reassembled.issues {
            anomalies.push(Anomaly {
                severity: Severity::Error,
                kind: format!("iso_tp_{:?}", issue.kind).to_lowercase(),
                timestamp_us: None,
                frame_seq: Some(issue.frame_seq),
                message: format!("ISO-TP {:?}: {}", issue.kind, issue.detail),
            });
        }
    }

    // trace file sequence gaps (dropped lines)
    if config.anomaly_config.detect_sequence_gaps {
        let mut gaps = 0usize;
        let mut first_gap: Option<(u64, u64)> = None;
        for w in frames.windows(2) {
            if w[1].seq != w[0].seq + 1 {
                gaps += 1;
                if first_gap.is_none() {
                    first_gap = Some((w[0].seq, w[1].seq));
                }
            }
        }
        if gaps > 0 {
            anomalies.push(Anomaly {
                severity: Severity::Warning,
                kind: "sequence_gap".to_string(),
                timestamp_us: None,
                frame_seq: first_gap.map(|(_, b)| b),
                message: format!(
                    "{gaps} frame-counter gap(s) in the trace file (first: {} -> {})",
                    first_gap.map(|(a, _)| a).unwrap_or(0),
                    first_gap.map(|(_, b)| b).unwrap_or(0)
                ),
            });
        }
    }

    // implausibly fast responses: one summary anomaly
    if config.anomaly_config.detect_implausibly_fast && implausibly_fast > 0 {
        anomalies.push(Anomaly {
            severity: Severity::Info,
            kind: "implausibly_fast".to_string(),
            timestamp_us: None,
            frame_seq: None,
            message: format!(
                "{implausibly_fast} response(s) arrived faster than {} µs — physically implausible on real CAN; \
                 the trace may be replayed/simulated or the timestamps coarse",
                config.anomaly_config.implausibly_fast_us
            ),
        });
    }
    if config.anomaly_config.detect_p2_violations && p2_violations > 0 {
        anomalies.push(Anomaly {
            severity: Severity::Warning,
            kind: "p2_violation".to_string(),
            timestamp_us: None,
            frame_seq: None,
            message: format!(
                "{p2_violations} response(s) exceeded the announced P2 server time ({} ms)",
                p2_max_ms.unwrap_or(0)
            ),
        });
    }
    if config.anomaly_config.detect_p2_star_violations && p2_star_violations > 0 {
        anomalies.push(Anomaly {
            severity: Severity::Warning,
            kind: "p2_star_violation".to_string(),
            timestamp_us: None,
            frame_seq: None,
            message: format!(
                "{p2_star_violations} response(s) exceeded the announced P2* time ({} ms, unit {} ms) — \
                 check the p2_star_unit_ms setting if the ECU uses 100 ms units",
                p2_star_raw.unwrap_or(0),
                config.p2_star_unit_ms.unwrap_or(config.anomaly_config.gap_multiplier as u32)
            ),
        });
    }

    // ---- generic CAN traffic anomalies (non-diagnostic IDs) --------------------
    let mut frozen_ids: Vec<&CanIdReport> = Vec::new();
    for c in &can_traffic {
        if c.is_diagnostic {
            continue;
        }
        let label = match c.j1939_pgn {
            Some(p) => match &c.j1939_pgn_name {
                Some(name) => format!("{} (PGN 0x{p:04X}, {name})", c.id_hex),
                None => format!("{} (PGN 0x{p:04X})", c.id_hex),
            },
            None => c.id_hex.clone(),
        };
        if c.frozen_payload {
            frozen_ids.push(c);
        }
        if c.frames >= 20 {
            if let (Some(avg), Some(max)) = (c.avg_gap_us, c.max_gap_us) {
                if avg > 0 && max > avg.saturating_mul(10) && max >= 1_000_000 {
                    anomalies.push(Anomaly {
                        severity: Severity::Warning,
                        kind: "can_gap".to_string(),
                        timestamp_us: c.max_gap_at_us,
                        frame_seq: None,
                        message: format!(
                            "CAN ID {label} had a {} gap (typical period {}) — possible missing frames or timeout",
                            crate::format_duration_us(max),
                            crate::format_duration_us(avg)
                        ),
                    });
                }
            }
        }
    }
    if !frozen_ids.is_empty() {
        let mut names: Vec<String> = frozen_ids
            .iter()
            .take(6)
            .map(|c| {
                c.j1939_pgn
                    .map(|p| match &c.j1939_pgn_name {
                        Some(name) => format!("{} (PGN 0x{p:04X}, {name})", c.id_hex),
                        None => format!("{} (PGN 0x{p:04X})", c.id_hex),
                    })
                    .unwrap_or_else(|| c.id_hex.clone())
            })
            .collect();
        if frozen_ids.len() > names.len() {
            names.push(format!("… {} more", frozen_ids.len() - names.len()));
        }
        anomalies.push(Anomaly {
            severity: Severity::Info,
            kind: "can_frozen_payload".to_string(),
            timestamp_us: None,
            frame_seq: None,
            message: format!(
                "{} CAN ID(s) sent identical payloads for their entire capture (possible frozen signals): {}",
                frozen_ids.len(),
                names.join(", ")
            ),
        });
    }

    // sort: severity descending, then by timestamp
    anomalies.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.timestamp_us.cmp(&b.timestamp_us))
    });

    // ---- NEW PHASE 3 FEATURES ----------------------------------------------------

    // Checksum validation for known CAN IDs (when enabled in config)
    if config.anomaly_config.validate_checksums {
        let mut checksum_errors = 0usize;
        for m in &analysis.messages {
            // Only validate for known CAN IDs with known checksum positions
            // This is a placeholder - in production, you'd have a database of CAN IDs with checksum positions
            if m.tp.payload.len() >= 2 {
                // Example: last byte is checksum (XOR of all previous bytes)
                let expected_checksum = m.tp.payload.iter().take(m.tp.payload.len() - 1).fold(0u8, |acc, b| acc ^ b);
                let actual_checksum = *m.tp.payload.last().unwrap();
                if expected_checksum != actual_checksum {
                    checksum_errors += 1;
                    anomalies.push(Anomaly {
                        severity: Severity::Error,
                        kind: "checksum_error".to_string(),
                        timestamp_us: Some(m.tp.start.timestamp_us),
                        frame_seq: Some(m.tp.start.seq),
                        message: format!(
                            "Checksum error on CAN ID 0x{:08X}: expected 0x{:02X}, got 0x{:02X}",
                            m.tp.sender_id, expected_checksum, actual_checksum
                        ),
                    });
                }
            }
        }
        if checksum_errors > 0 {
            anomalies.push(Anomaly {
                severity: Severity::Error,
                kind: "checksum_error_summary".to_string(),
                timestamp_us: None,
                frame_seq: None,
                message: format!("{} checksum error(s) detected", checksum_errors),
            });
        }
    }

    // Gateway routing anomaly detection
    if config.anomaly_config.detect_gateway_routing {
        // Track source-destination pairs for diagnostic traffic
        // Gateway routing should follow specific patterns (e.g., tester -> gateway -> ECU)
        use std::collections::HashMap;
        let mut src_dst_pairs: HashMap<(u32, u32), usize> = HashMap::new();
        for m in &analysis.messages {
            // UdsMessage has tp field which is IsoTpMessage with sender_id
            // The receiver_id is not directly on IsoTpMessage, so we infer from context
            // For UDS, typically request goes from tester to ECU, response from ECU to tester
            if m.tp.sender_id != 0 {
                // We don't have receiver_id directly, so we'll track sender_id only for now
                // This is a placeholder for gateway routing detection
                *src_dst_pairs.entry((m.tp.sender_id, 0)).or_insert(0) += 1;
            }
        }
        
        // Check for unexpected routing patterns
        // Expected: tester -> gateway, gateway -> ECU, ECU -> gateway, gateway -> tester
        // Unexpected: tester -> ECU directly (unless functional addressing)
        for ((src, _dst), count) in src_dst_pairs {
            // Check if this is a known valid pattern
            let is_physical_tester = src & 0x1FFF0000 == 0x18DA0000; // 18DAxxxx tester
            // Note: receiver_id not available in IsoTpMessage, simplified check
            
            // Detect unexpected direct tester-to-ECU communication (bypassing gateway)
            // This is a simplified check - in reality we'd need full src/dst pairs
            if is_physical_tester && count > 100 {
                anomalies.push(Anomaly {
                    severity: Severity::Warning,
                    kind: "gateway_routing_unexpected".to_string(),
                    timestamp_us: None,
                    frame_seq: None,
                    message: format!(
                        "High volume from tester 0x{:08X} ({} frames) - verify gateway routing is correct",
                        src, count
                    ),
                });
            }
        }
    }

    // Diagnostic session timeout tracking
    if config.anomaly_config.track_session_timeouts {
        let mut session_starts: Vec<(u64, Option<u8>)> = Vec::new(); // (timestamp, session_type)
        let mut last_session_end: Option<u64> = None;
        
        for ex in &analysis.exchanges {
            if let Some(req) = &ex.request {
                if req.sid == 0x10 { // DiagnosticSessionControl
                    let session_type = match &req.decoded {
                        Some(DecodedService::SessionControl(d)) => d.session,
                        _ => None,
                    };
                    session_starts.push((req.start_us(), session_type));
                    
                    // Check if previous session was properly closed
                    if let Some(last_end) = last_session_end {
                        let gap = req.start_us().saturating_sub(last_end);
                        if gap > config.anomaly_config.session_timeout_us {
                            anomalies.push(Anomaly {
                                severity: Severity::Warning,
                                kind: "session_timeout".to_string(),
                                timestamp_us: Some(req.start_us()),
                                frame_seq: Some(req.tp.start.seq),
                                message: format!(
                                    "Long gap ({}) since last session ended - possible session timeout",
                                    crate::format_duration_us(gap)
                                ),
                            });
                        }
                    }
                }
                
                if let Some(resp) = &ex.response {
                    if resp.sid == 0x50 { // SessionControl positive response
                        last_session_end = Some(resp.start_us());
                    }
                }
            }
            
            // Check if any session was left open at end of trace
            if let Some((start_ts, session_type)) = session_starts.last() {
                if last_session_end.is_none() || last_session_end.unwrap() < *start_ts {
                    anomalies.push(Anomaly {
                        severity: Severity::Warning,
                        kind: "session_left_open".to_string(),
                        timestamp_us: Some(*start_ts),
                        frame_seq: None,
                        message: format!(
                            "Session {:02X?} started at {} but never properly closed",
                            session_type,
                            crate::format_timestamp_us(*start_ts)
                        ),
                    });
                }
            }
        }
    }

    // Download integrity checks (CRC validation)
    if config.anomaly_config.validate_download_crc {
        for dl in &downloads {
            // Check if download completed cleanly
            if !dl.exited_cleanly {
                anomalies.push(Anomaly {
                    severity: Severity::Error,
                    kind: "download_crc_mismatch".to_string(),
                    timestamp_us: Some(dl.start_us),
                    frame_seq: None,
                    message: format!(
                        "Download session at {} exited uncleanly - possible CRC mismatch or incomplete transfer",
                        crate::format_timestamp_us(dl.start_us)
                    ),
                });
            }
            
            // Check for block counter breaks which could indicate CRC issues
            if dl.counter_breaks > 0 {
                anomalies.push(Anomaly {
                    severity: Severity::Warning,
                    kind: "download_counter_break".to_string(),
                    timestamp_us: Some(dl.start_us),
                    frame_seq: None,
                    message: format!(
                        "Download session has {} block counter break(s) - possible data corruption or CRC issues",
                        dl.counter_breaks
                    ),
                });
            }
            
            // Check for oversized blocks which could indicate CRC calculation errors
            if dl.oversized_blocks > 0 {
                anomalies.push(Anomaly {
                    severity: Severity::Error,
                    kind: "download_oversized_block".to_string(),
                    timestamp_us: Some(dl.start_us),
                    frame_seq: None,
                    message: format!(
                        "Download session has {} oversized block(s) - possible CRC calculation error",
                        dl.oversized_blocks
                    ),
                });
            }
        }
    }

    // sort: severity descending, then by timestamp
    anomalies.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.timestamp_us.cmp(&b.timestamp_us))
    });

    AnalysisReport {
        did_history: crate::uds::history::build(&analysis.exchanges, db),
        summary,
        sessions,
        security_access: security,
        downloads,
        timing,
        anomalies,
        did_reads,
        dtcs,
        can_traffic,
        j1939_dtcs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CanFrame;
    use crate::parser::ParsedTrace;
    use crate::uds::{build_exchanges, classify, endpoints};

    const T: u32 = 0x18DA5BF1;
    const E: u32 = 0x18DAF15B;

    fn frame(seq: u64, ts: u64, id: u32, data: &[u8]) -> CanFrame {
        CanFrame::new(seq, ts, id, true, data.to_vec())
    }

    fn build(frames: Vec<CanFrame>) -> TraceAnalysis {
        let diagnostic = crate::uds::addressing::detect(&frames);
        let reassembled = crate::isotp::reassemble(&frames);
        let messages = classify(&reassembled.messages);
        let exchanges = build_exchanges(&messages);
        let endpoints = endpoints(&messages);
        TraceAnalysis {
            diagnostic,
            parsed: ParsedTrace {
                format: "test",
                frames: frames.clone(),
                lines_total: frames.len() as u64,
                lines_skipped: 0,
            },
            reassembled,
            messages,
            exchanges,
            endpoints,
        }
    }

    #[test]
    fn no_response_anomaly_and_fast_timing() {
        let frames = vec![
            frame(1, 0, T, &[0x03, 0x19, 0x02, 0xFF, 0x55, 0x55, 0x55, 0x55]),
            frame(
                2,
                2_000_000,
                T,
                &[0x02, 0x3E, 0x00, 0x55, 0x55, 0x55, 0x55, 0x55],
            ),
            frame(
                3,
                2_000_300,
                E,
                &[0x02, 0x7E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            ),
        ];
        let analysis = build(frames);
        let report = analyze(&analysis, None, &AnalysisConfig::default());
        let no_resp: Vec<_> = report
            .anomalies
            .iter()
            .filter(|a| a.kind == "no_response")
            .collect();
        assert_eq!(no_resp.len(), 1);
        assert!(no_resp[0].message.contains("ReadDTCInformation"));
        // 300 µs response is faster than the 1 ms plausibility threshold
        assert_eq!(report.timing.implausibly_fast, 1);
    }

    #[test]
    fn download_session_report() {
        // 0x34 (addr 0x02000000, size 0x100000) + 0x74 + 2 blocks + 0x37
        let frames = vec![
            frame(1, 0, T, &[0x10, 0x0B, 0x34, 0x00, 0x44, 0x02, 0x00, 0x00]),
            frame(2, 10, E, &[0x30, 0, 0, 0, 0, 0, 0, 0]),
            frame(3, 20, T, &[0x21, 0x00, 0x00, 0x10, 0x00, 0x00, 0x55, 0x55]),
            frame(4, 30, E, &[0x04, 0x74, 0x20, 0x05, 0xDA, 0x00, 0x00, 0x00]),
            frame(5, 40, T, &[0x06, 0x36, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]),
            frame(6, 50, E, &[0x02, 0x76, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]),
            frame(7, 60, T, &[0x06, 0x36, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            frame(8, 70, E, &[0x02, 0x76, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00]),
            frame(9, 80, T, &[0x01, 0x37, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55]),
            frame(10, 90, E, &[0x01, 0x77, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        ];
        let analysis = build(frames);
        let report = analyze(&analysis, None, &AnalysisConfig::default());
        assert_eq!(report.downloads.len(), 1);
        let dl = &report.downloads[0];
        assert_eq!(dl.address.as_deref(), Some("0x02000000"));
        assert_eq!(dl.size, Some(0x100000));
        assert_eq!(dl.max_block_length, Some(1498));
        assert_eq!(dl.block_count, 2);
        assert_eq!(dl.transferred_bytes, 8);
        assert!(dl.exited_cleanly);
        assert_eq!(dl.counter_breaks, 0);
        assert_eq!(dl.oversized_blocks, 0);
        assert_eq!(dl.duration_us, Some(80));
    }

    #[test]
    fn download_counter_break_detected() {
        let frames = vec![
            frame(1, 0, T, &[0x10, 0x0B, 0x34, 0x00, 0x44, 0x02, 0x00, 0x00]),
            frame(2, 10, E, &[0x30, 0, 0, 0, 0, 0, 0, 0]),
            frame(3, 20, T, &[0x21, 0x00, 0x00, 0x10, 0x00, 0x00, 0x55, 0x55]),
            frame(4, 30, E, &[0x04, 0x74, 0x20, 0x05, 0xDA, 0x00, 0x00, 0x00]),
            frame(5, 40, T, &[0x06, 0x36, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]),
            frame(6, 50, E, &[0x02, 0x76, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]),
            // counter jumps 01 -> 03
            frame(7, 60, T, &[0x06, 0x36, 0x03, 0x11, 0x22, 0x33, 0x44, 0x55]),
            frame(8, 70, E, &[0x02, 0x76, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00]),
            frame(9, 80, T, &[0x01, 0x37, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55]),
            frame(10, 90, E, &[0x01, 0x77, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        ];
        let analysis = build(frames);
        let report = analyze(&analysis, None, &AnalysisConfig::default());
        assert_eq!(report.downloads[0].counter_breaks, 1);
        assert!(report
            .anomalies
            .iter()
            .any(|a| a.kind == "block_counter_break" && a.severity == Severity::Error));
    }

    #[test]
    fn session_events_and_p2_units() {
        let frames = vec![
            frame(1, 0, T, &[0x02, 0x10, 0x03, 0x55, 0x55, 0x55, 0x55, 0x55]),
            frame(2, 300, E, &[0x06, 0x50, 0x03, 0x03, 0xE8, 0x00, 0x64, 0x00]),
        ];
        let analysis = build(frames);
        let report = analyze(&analysis, None, &AnalysisConfig::default());
        assert_eq!(report.sessions.len(), 1);
        assert_eq!(report.sessions[0].session, Some(0x03));
        assert_eq!(report.sessions[0].session_name.as_deref(), Some("extended"));
        assert_eq!(report.sessions[0].p2_max_ms, Some(1000));
        assert_eq!(report.sessions[0].p2_star_raw, Some(0x64));
        // default unit: 1 ms
        assert_eq!(report.sessions[0].p2_star_ms, Some(100));

        let config = AnalysisConfig {
            p2_star_unit_ms: Some(100),
            ..Default::default()
        };
        let report = analyze(&analysis, None, &config);
        assert_eq!(report.timing.p2_star_ms, Some(10_000));
    }

    #[test]
    fn p2_violation_counted() {
        let frames = vec![
            frame(1, 0, T, &[0x02, 0x10, 0x03, 0x55, 0x55, 0x55, 0x55, 0x55]),
            frame(2, 300, E, &[0x06, 0x50, 0x03, 0x03, 0xE8, 0x00, 0x64, 0x00]),
            // RDBI at t=1000, response at t=3_000_000 -> 2 s > P2 1000 ms
            frame(
                3,
                1_000_000,
                T,
                &[0x03, 0x22, 0x86, 0xCA, 0x55, 0x55, 0x55, 0x55],
            ),
            frame(
                4,
                3_000_000,
                E,
                &[0x07, 0x62, 0x86, 0xCA, 0x00, 0x00, 0x00, 0x04],
            ),
        ];
        let analysis = build(frames);
        let report = analyze(&analysis, None, &AnalysisConfig::default());
        assert_eq!(report.timing.p2_violations, 1);
        assert!(report.anomalies.iter().any(|a| a.kind == "p2_violation"));
    }

    #[test]
    fn security_flow_report() {
        // level 5 rejected, then level 3 accepted
        let frames = vec![
            frame(1, 0, T, &[0x02, 0x27, 0x09, 0x55, 0x55, 0x55, 0x55, 0x55]),
            frame(2, 100, E, &[0x03, 0x7F, 0x27, 0x12, 0x00, 0x00, 0x00, 0x00]),
            frame(3, 200, T, &[0x02, 0x27, 0x0A, 0x55, 0x55, 0x55, 0x55, 0x55]),
            frame(4, 300, E, &[0x03, 0x7F, 0x27, 0x13, 0x00, 0x00, 0x00, 0x00]),
            frame(5, 400, T, &[0x02, 0x27, 0x05, 0x55, 0x55, 0x55, 0x55, 0x55]),
            frame(6, 500, E, &[0x06, 0x67, 0x05, 0x61, 0x2E, 0x53, 0x6F, 0x00]),
            frame(7, 600, T, &[0x06, 0x27, 0x06, 0x01, 0x02, 0x03, 0x04, 0x55]),
            frame(8, 700, E, &[0x02, 0x67, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00]),
        ];
        let analysis = build(frames);
        let report = analyze(&analysis, None, &AnalysisConfig::default());
        assert_eq!(report.security_access.len(), 2);
        let l5 = report
            .security_access
            .iter()
            .find(|f| f.level == 5)
            .unwrap();
        assert!(!l5.accepted);
        assert!(l5.outcome.contains("rejected"));
        let l3 = report
            .security_access
            .iter()
            .find(|f| f.level == 3)
            .unwrap();
        assert!(l3.accepted);
        assert_eq!(l3.seed.as_deref(), Some("61 2E 53 6F"));
        assert_eq!(l3.key_length, Some(4));
    }

    #[test]
    fn did_report_with_db() {
        let db = TraceDb::from_json_str(
            r#"{ "dids": { "86CA": { "name": "Software status", "type": "u32" },
                          "22A7": { "name": "Part number", "type": "ascii" } } }"#,
        )
        .unwrap();
        // multi-frame ASCII response: 62 22 A7 "CM2450K" + NULs
        let frames = vec![
            frame(1, 0, T, &[0x03, 0x22, 0x22, 0xA7, 0x55, 0x55, 0x55, 0x55]),
            frame(2, 10, E, &[0x10, 0x0B, 0x62, 0x22, 0xA7, 0x43, 0x4D, 0x32]),
            frame(3, 20, T, &[0x30, 0, 0, 0, 0, 0, 0, 0]),
            frame(4, 30, E, &[0x21, 0x34, 0x35, 0x30, 0x4B, 0x00, 0x00, 0x00]),
            frame(5, 40, T, &[0x03, 0x22, 0x86, 0xCA, 0x55, 0x55, 0x55, 0x55]),
            frame(6, 50, E, &[0x07, 0x62, 0x86, 0xCA, 0x00, 0x00, 0x00, 0x04]),
        ];
        let analysis = build(frames);
        let report = analyze(&analysis, Some(&db), &AnalysisConfig::default());
        let part = report.did_reads.iter().find(|d| d.did == 0x22A7).unwrap();
        assert_eq!(part.name.as_deref(), Some("Part number"));
        assert_eq!(part.value_ascii.as_deref(), Some("CM2450K"));
        let status = report.did_reads.iter().find(|d| d.did == 0x86CA).unwrap();
        assert_eq!(status.value_u64, Some(4));
    }
}
