//! Human-readable rendering of the analysis report (CLI).

use trace_core::analysis::{AnalysisReport, Severity};
use trace_core::db::TraceDb;
use trace_core::uds::display;
use trace_core::{format_duration_us, format_timestamp_us, TraceAnalysis};

/// Formats an integer with thousands separators (1,234,567).
fn commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

pub fn summary(report: &AnalysisReport, db: Option<&TraceDb>) -> String {
    let mut s = String::new();
    let sum = &report.summary;

    s.push_str("UDS Trace Analyzer\n");
    s.push_str("==================\n");
    if let Some(name) = db.and_then(|d| d.module_name.as_ref()) {
        s.push_str(&format!("Module:         {name}\n"));
    }
    s.push_str(&format!("Format:         {}\n", sum.format));
    s.push_str(&format!(
        "Duration:       {}  ({} frames, {} UDS messages, {} exchanges)\n",
        format_duration_us(sum.duration_us),
        sum.frames,
        sum.uds_messages,
        sum.exchanges
    ));
    s.push_str(&format!("CAN ID setup:   {}\n", sum.diagnostic_method));
    s.push_str(&format!(
        "Endpoints:      client {}  <->  server {}\n",
        sum.client_id
            .map(|id| format!("0x{id:08X}"))
            .unwrap_or_else(|| "?".into()),
        sum.server_id
            .map(|id| format!("0x{id:08X}"))
            .unwrap_or_else(|| "?".into()),
    ));
    s.push_str(&format!("ISO-TP:         {} issue(s)\n", sum.iso_tp_issues));
    if sum.j1939_frames > 0 {
        s.push_str(&format!(
            "J1939 / 29-bit: {} non-diagnostic frame(s) across {} PGN(s)\n",
            sum.j1939_frames, sum.j1939_pgns
        ));
    }

    if sum.uds_messages == 0 && sum.frames > 0 {
        if sum.j1939_frames > 0 {
            s.push_str(&format!(
                "\nNOTE: parsed {} frames across {} CAN IDs; J1939 / 29-bit CAN traffic accounts for {} frames across {} PGNs and no UDS diagnostic traffic was detected.\n",
                sum.frames, sum.distinct_can_ids, sum.j1939_frames, sum.j1939_pgns
            ));
        } else {
            s.push_str(&format!(
                "\nNOTE: parsed {} frames across {} CAN IDs, but no UDS diagnostic traffic was detected.\n",
                sum.frames, sum.distinct_can_ids
            ));
        }
    }

    // ---- CAN traffic summary for traces without decoded UDS traffic ----
    if sum.uds_messages == 0 && !report.can_traffic.is_empty() {
        s.push_str("\nCAN traffic (top 32 by frame count):\n");
        for c in report.can_traffic.iter().take(32) {
            let kind = if c.is_diagnostic {
                "UDS".to_string()
            } else if let Some(p) = c.j1939_pgn {
                match &c.j1939_pgn_name {
                    Some(name) => format!("J1939 PGN 0x{p:04X} ({name})"),
                    None => format!("J1939 PGN 0x{p:04X}"),
                }
            } else if c.extended {
                "29-bit CAN".to_string()
            } else {
                "11-bit CAN".to_string()
            };
            let flags = if c.frozen_payload {
                "  [frozen payload]"
            } else {
                ""
            };
            s.push_str(&format!(
                "  {}  {:>9} frames  avg {:<10}  {:>5} payload changes  {}{}\n",
                c.id_hex,
                c.frames,
                c.avg_gap_us
                    .map(format_duration_us)
                    .unwrap_or_else(|| "-".into()),
                c.payload_changes,
                kind,
                flags
            ));
        }
        if report.can_traffic.len() > 32 {
            s.push_str(&format!(
                "  ... {} more CAN IDs (see JSON report)\n",
                report.can_traffic.len() - 32
            ));
        }
    }

    // ---- request breakdown ----
    if !sum.requests_by_service.is_empty() {
        s.push_str("\nRequests:\n");
        for (key, count) in &sum.requests_by_service {
            s.push_str(&format!("  {count:>7}  {key}\n"));
        }
    }

    // ---- negative responses ----
    if !sum.negative_responses.is_empty() {
        s.push_str("\nNegative responses:\n");
        for (key, count) in &sum.negative_responses {
            s.push_str(&format!("  {count:>7}  {key}\n"));
        }
    }

    // ---- sessions ----
    if !report.sessions.is_empty() {
        s.push_str("\nDiagnostic sessions:\n");
        for ev in &report.sessions {
            s.push_str(&format!(
                "  {}  {:02X} {}   P2={} ms  P2*={} (x{} -> {} ms)\n",
                format_timestamp_us(ev.timestamp_us),
                ev.session.unwrap_or(0),
                ev.session_name.as_deref().unwrap_or("?"),
                ev.p2_max_ms.map(|v| v.to_string()).unwrap_or("-".into()),
                ev.p2_star_raw.map(|v| v.to_string()).unwrap_or("-".into()),
                report.timing.p2_star_unit_ms,
                ev.p2_star_ms.map(|v| v.to_string()).unwrap_or("-".into()),
            ));
        }
    }

    // ---- security access ----
    if !report.security_access.is_empty() {
        s.push_str("\nSecurity access:\n");
        for f in &report.security_access {
            let level_name = db
                .and_then(|d| d.security_level(f.level))
                .and_then(|e| e.name.as_deref())
                .map(|n| format!(" [{n}]"))
                .unwrap_or_default();
            s.push_str(&format!(
                "  level {}{}: {}{}",
                f.level,
                level_name,
                f.outcome,
                f.seed
                    .as_ref()
                    .map(|seed| format!(", seed {seed}"))
                    .unwrap_or_default()
            ));
            if let Some(len) = f.key_length {
                s.push_str(&format!(", key {len} bytes"));
            }
            s.push('\n');
        }
    }

    // ---- downloads ----
    if !report.downloads.is_empty() {
        s.push_str("\nDownload sessions:\n");
        for d in &report.downloads {
            let dur = d
                .duration_us
                .map(format_duration_us)
                .unwrap_or_else(|| "-".into());
            let thr = d
                .throughput_bytes_per_s
                .map(|v| format!("{} B/s", commas(v as u64)))
                .unwrap_or_else(|| "-".into());
            s.push_str(&format!(
                "  #{}  addr {}  size {}  blocks {}  {} bytes  {}  {}  max block {}{}",
                d.index + 1,
                d.address.as_deref().unwrap_or("?"),
                d.size
                    .map(|v| format!("0x{v:X}"))
                    .unwrap_or_else(|| "?".into()),
                d.block_count,
                commas(d.transferred_bytes),
                dur,
                thr,
                d.max_block_length
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into()),
                if d.exited_cleanly {
                    ""
                } else {
                    "  [NOT EXITED CLEANLY]"
                },
            ));
            if d.counter_breaks > 0 {
                s.push_str(&format!("  [{} counter breaks]", d.counter_breaks));
            }
            if d.oversized_blocks > 0 {
                s.push_str(&format!("  [{} oversized]", d.oversized_blocks));
            }
            s.push('\n');
        }
    }

    // ---- timing ----
    let t = &report.timing;
    s.push_str("\nTiming:\n");
    s.push_str(&format!(
        "  P2={} ms  P2*={} (unit {} ms -> {} ms)\n",
        t.p2_max_ms.map(|v| v.to_string()).unwrap_or("-".into()),
        t.p2_star_raw.map(|v| v.to_string()).unwrap_or("-".into()),
        t.p2_star_unit_ms,
        t.p2_star_ms.map(|v| v.to_string()).unwrap_or("-".into()),
    ));
    s.push_str(&format!(
        "  P2 violations: {}   P2* violations: {}   implausibly fast responses: {}\n",
        t.p2_violations, t.p2_star_violations, t.implausibly_fast
    ));
    if !t.slowest.is_empty() {
        s.push_str("  Slowest exchanges:\n");
        for slow in t.slowest.iter().take(5) {
            s.push_str(&format!(
                "    {}  0x{:02X} {}  {} ({} pending){}\n",
                format_timestamp_us(slow.timestamp_us),
                slow.request_sid,
                slow.service,
                format_duration_us(slow.delta_us),
                slow.pending_count,
                if slow.negative { "  [negative]" } else { "" },
            ));
        }
    }

    // ---- anomalies ----
    s.push_str(&format!("\nAnomalies ({}):\n", report.anomalies.len()));
    if report.anomalies.is_empty() {
        s.push_str("  none\n");
    }
    let shown = report.anomalies.iter().take(40);
    for a in shown {
        let tag = match a.severity {
            Severity::Error => "ERROR",
            Severity::Warning => "WARN ",
            Severity::Info => "INFO ",
        };
        s.push_str(&format!("  [{tag}] {}\n", a.message));
    }
    if report.anomalies.len() > 40 {
        s.push_str(&format!(
            "  ... {} more (see JSON report)\n",
            report.anomalies.len() - 40
        ));
    }

    // ---- DID reads ----
    if !report.did_reads.is_empty() {
        s.push_str(&format!("\nDID reads ({}):\n", report.did_reads.len()));
        for d in &report.did_reads {
            let name = d.name.as_deref().unwrap_or("");
            let value = if let Some(v) = &d.value_ascii {
                format!("ascii \"{v}\"")
            } else if let Some(v) = d.value_u64 {
                match d.value_type.as_str() {
                    "u8" => format!("{} (u8)", v),
                    "u16" => format!("{v} (u16)"),
                    "u32" => format!("{v} (u32)"),
                    "u64" => format!("{v} (u64)"),
                    _ => format!("{}", v),
                }
            } else if let Some(v) = &d.last_value_hex {
                format!("raw {v}")
            } else {
                "-".into()
            };
            let neg = if d.negatives > 0 {
                format!("  [{} negative]", d.negatives)
            } else {
                String::new()
            };
            s.push_str(&format!(
                "  0x{:04X}  {:<28} {:<6} {}{}  ({} reads{})\n",
                d.did,
                name,
                d.value_type,
                value,
                d.unit.as_ref().map(|u| format!(" {u}")).unwrap_or_default(),
                d.reads,
                neg,
            ));
        }
    }

    // ---- DTCs ----
    if !report.dtcs.is_empty() {
        s.push_str(&format!("\nDTCs ({}):\n", report.dtcs.len()));
        for d in &report.dtcs {
            s.push_str(&format!(
                "  {}  {}  status {}  {}\n",
                d.code,
                d.raw_hex,
                d.status
                    .map(|v| format!("{v:02X}"))
                    .unwrap_or_else(|| "--".into()),
                d.name.as_deref().unwrap_or(""),
            ));
        }
    }

    // ---- J1939 DM1/DM2 faults ----
    if !report.j1939_dtcs.is_empty() {
        s.push_str(&format!(
            "\nJ1939 DM1/DM2 fault codes ({}):\n",
            report.j1939_dtcs.len()
        ));
        for d in &report.j1939_dtcs {
            s.push_str(&format!(
                "  {}  SPN {} FMI {} OC {}{}  SA 0x{:02X}  x{}  {}  (first {}, last {})\n",
                if d.pgn == 0xFECA { "DM1" } else { "DM2" },
                d.spn,
                d.fmi,
                d.oc,
                if d.cm { " CM" } else { "" },
                d.source_address,
                d.occurrences,
                d.lamps,
                format_timestamp_us(d.first_us),
                format_timestamp_us(d.last_us),
            ));
        }
    }

    s
}

/// Verbose listing of every exchange.
pub fn exchanges(analysis: &TraceAnalysis) -> String {
    let mut s = String::new();
    s.push_str("Exchanges:\n");
    for (i, ex) in analysis.exchanges.iter().enumerate() {
        if let Some(req) = &ex.request {
            s.push_str(&format!(
                "#{:<6} {}  REQ  {}\n",
                i + 1,
                format_timestamp_us(req.start_us()),
                display::one_line(req)
            ));
        }
        for p in &ex.pending {
            s.push_str(&format!(
                "{}        PENDING  NRC 0x{:02X} responsePending\n",
                format_timestamp_us(p.start_us()),
                p.nrc.unwrap_or(0)
            ));
        }
        if let Some(resp) = &ex.response {
            let delta = ex
                .final_response_delta_us()
                .map(format_duration_us)
                .unwrap_or_else(|| "-".into());
            s.push_str(&format!(
                "{}        RSP  {}  ({})\n",
                format_timestamp_us(resp.start_us()),
                display::one_line(resp),
                delta
            ));
        }
    }
    s
}
