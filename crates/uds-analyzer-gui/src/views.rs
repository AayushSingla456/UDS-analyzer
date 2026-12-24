//! Tab renderers for the UDS Trace Analyzer GUI.

use eframe::egui;
use egui_extras::{Column, TableBuilder};
use trace_core::analysis::{AnalysisReport, Severity};
use trace_core::uds::display;
use trace_core::{format_duration_us, format_timestamp_us, MessageKind};

use crate::App;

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

fn kv(ui: &mut egui::Ui, key: &str, value: String) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(key).weak());
        ui.label(value);
    });
}

fn section_title(ui: &mut egui::Ui, title: &str) {
    ui.add_space(8.0);
    ui.heading(title);
    ui.separator();
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

pub fn overview(ui: &mut egui::Ui, report: &AnalysisReport) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        let s = &report.summary;
        if s.frames > 0 && s.uds_messages == 0 {
            ui.add_space(6.0);
            let message = if s.j1939_frames > 0 {
                format!(
                    "No UDS diagnostics detected. Parsed {} frames from {} CAN IDs; J1939 / 29-bit CAN \
                     traffic accounts for {} frames across {} PGNs. Open the CAN Traffic tab for per-ID \
                     timing, payload changes, decoded signals and PGN details.",
                    s.frames, s.distinct_can_ids, s.j1939_frames, s.j1939_pgns
                )
            } else {
                format!(
                    "No UDS diagnostics detected. Parsed {} frames from {} CAN IDs. Open the CAN Traffic \
                     tab for per-ID timing, payload changes and raw CAN details.",
                    s.frames, s.distinct_can_ids
                )
            };
            ui.colored_label(egui::Color32::LIGHT_YELLOW, message);
        }
        section_title(ui, "Trace");
        egui::Grid::new("overview_grid").num_columns(2).spacing([24.0, 4.0]).show(ui, |ui| {
            kv(ui, "Format", s.format.clone());
            kv(ui, "Duration", format_duration_us(s.duration_us));
            ui.end_row();
            kv(ui, "Frames", s.frames.to_string());
            kv(ui, "CAN IDs", s.distinct_can_ids.to_string());
            ui.end_row();
            kv(ui, "Diagnostic frames", s.diagnostic_frames.to_string());
            kv(
                ui,
                "Other CAN frames (retained, not UDS decoded)",
                s.other_can_frames.to_string(),
            );
            ui.end_row();
            kv(ui, "UDS messages", s.uds_messages.to_string());
            kv(ui, "Exchanges", s.exchanges.to_string());
            ui.end_row();
            kv(ui, "ISO-TP issues", s.iso_tp_issues.to_string());
            kv(ui, "CAN ID detection", s.diagnostic_method.clone());
            ui.end_row();
            kv(
                ui,
                "Client (tester)",
                s.client_id.map(|id| format!("0x{id:08X}")).unwrap_or_else(|| "?".into()),
            );
            kv(
                ui,
                "Server (ECU)",
                s.server_id.map(|id| format!("0x{id:08X}")).unwrap_or_else(|| "?".into()),
            );
            ui.end_row();
            kv(
                ui,
                "J1939 / 29-bit CAN",
                format!("{} frames across {} PGNs", s.j1939_frames, s.j1939_pgns),
            );
            kv(
                ui,
                "J1939 DM1/DM2 faults",
                report.j1939_dtcs.len().to_string(),
            );
            ui.end_row();
        });

        section_title(ui, "CAN IDs in trace (top 32 by frame count)");
        if report.can_traffic.is_empty() {
            ui.label("(no frames parsed)");
        } else {
            egui::Grid::new("can_id_grid")
                .num_columns(6)
                .spacing([18.0, 2.0])
                .show(ui, |ui| {
                    for title in ["CAN ID", "Type / PGN", "Frames", "Avg gap", "Changes", ""] {
                        ui.strong(title);
                    }
                    ui.end_row();
                    for c in report.can_traffic.iter().take(32) {
                        ui.monospace(&c.id_hex);
                        ui.label(crate::can_view::kind_label(c));
                        ui.monospace(format!("{:>9}", commas(c.frames as u64)));
                        ui.monospace(
                            c.avg_gap_us.map(format_duration_us).unwrap_or_else(|| "-".into()),
                        );
                        ui.monospace(c.payload_changes.to_string());
                        if c.frozen_payload {
                            ui.colored_label(egui::Color32::LIGHT_YELLOW, "frozen");
                        }
                        ui.end_row();
                    }
                });
        }

        if !report.j1939_dtcs.is_empty() {
            section_title(ui, "J1939 DM1/DM2 fault codes");
            for d in report.j1939_dtcs.iter().take(12) {
                ui.monospace(format!(
                    "{}  SPN {} FMI {} OC {}{}  SA 0x{:02X}  x{}  {}",
                    if d.pgn == 0xFECA { "DM1" } else { "DM2" },
                    d.spn,
                    d.fmi,
                    d.oc,
                    if d.cm { " (confirmed)" } else { "" },
                    d.source_address,
                    d.occurrences,
                    d.lamps,
                ));
            }
            if report.j1939_dtcs.len() > 12 {
                ui.label(format!(
                    "… {} more (see DIDs & DTCs)",
                    report.j1939_dtcs.len() - 12
                ));
            }
        }

        ui.columns(2, |cols| {
            section_title(&mut cols[0], "Requests");
            if s.requests_by_service.is_empty() {
                cols[0].label("(none)");
            }
            for (key, count) in &s.requests_by_service {
                cols[0].monospace(format!("{count:>7}  {key}"));
            }
            section_title(&mut cols[1], "Negative responses");
            if s.negative_responses.is_empty() {
                cols[1].label("(none)");
            }
            for (key, count) in &s.negative_responses {
                cols[1].monospace(format!("{count:>7}  {key}"));
            }
        });

        section_title(ui, "Diagnostic sessions");
        if report.sessions.is_empty() {
            ui.label("(none observed)");
        }
        for ev in &report.sessions {
            ui.monospace(format!(
                "{}  session {:02X} ({})   P2={} ms   P2*={} -> {} ms",
                format_timestamp_us(ev.timestamp_us),
                ev.session.unwrap_or(0),
                ev.session_name.as_deref().unwrap_or("?"),
                ev.p2_max_ms.map(|v| v.to_string()).unwrap_or("-".into()),
                ev.p2_star_raw.map(|v| v.to_string()).unwrap_or("-".into()),
                ev.p2_star_ms.map(|v| v.to_string()).unwrap_or("-".into()),
            ));
        }

        section_title(ui, "Security access");
        if report.security_access.is_empty() {
            ui.label("(none observed)");
        }
        for f in &report.security_access {
            let color = if f.accepted {
                egui::Color32::LIGHT_GREEN
            } else {
                egui::Color32::LIGHT_RED
            };
            ui.colored_label(
                color,
                format!(
                    "level {} — {}{}",
                    f.level,
                    f.outcome,
                    f.seed
                        .as_ref()
                        .map(|s| format!(", seed {s}"))
                        .unwrap_or_default()
                ),
            );
        }

        section_title(ui, "Download sessions");
        download_table(ui, report);

        section_title(ui, "Timing");
        let t = &report.timing;
        ui.monospace(format!(
            "P2={} ms   P2*={} (unit {} ms → {} ms)",
            t.p2_max_ms.map(|v| v.to_string()).unwrap_or("-".into()),
            t.p2_star_raw.map(|v| v.to_string()).unwrap_or("-".into()),
            t.p2_star_unit_ms,
            t.p2_star_ms.map(|v| v.to_string()).unwrap_or("-".into()),
        ));
        ui.monospace(format!(
            "P2 violations: {}   P2* violations: {}   implausibly fast: {}",
            t.p2_violations, t.p2_star_violations, t.implausibly_fast
        ));
        if !t.slowest.is_empty() {
            ui.add_space(4.0);
            ui.label("Slowest exchanges:");
            for slow in t.slowest.iter().take(5) {
                ui.monospace(format!(
                    "  {}  0x{:02X} {}  {} ({} pending){}",
                    format_timestamp_us(slow.timestamp_us),
                    slow.request_sid,
                    slow.service,
                    format_duration_us(slow.delta_us),
                    slow.pending_count,
                    if slow.negative { "  [negative]" } else { "" },
                ));
            }
        }
    });
}

fn download_table(ui: &mut egui::Ui, report: &AnalysisReport) {
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .column(Column::initial(40.0).at_least(30.0))
        .column(Column::initial(150.0).at_least(110.0))
        .column(Column::initial(120.0).at_least(90.0))
        .column(Column::initial(100.0).at_least(70.0))
        .column(Column::initial(130.0).at_least(100.0))
        .column(Column::initial(120.0).at_least(90.0))
        .column(Column::initial(120.0).at_least(90.0))
        .column(Column::initial(120.0).at_least(90.0))
        .column(Column::initial(300.0).at_least(200.0))
        .header(20.0, |mut header| {
            for title in [
                "#",
                "Address",
                "Size",
                "Blocks",
                "Bytes",
                "Duration",
                "Throughput",
                "Max blk",
                "Status",
            ] {
                header.col(|ui| {
                    ui.strong(title);
                });
            }
        })
        .body(|body| {
            body.rows(18.0, report.downloads.len(), |mut row| {
                let d = &report.downloads[row.index()];
                row.col(|ui| {
                    ui.monospace(format!("{}", d.index + 1));
                });
                row.col(|ui| {
                    ui.monospace(d.address.clone().unwrap_or_else(|| "?".into()));
                });
                row.col(|ui| {
                    ui.monospace(
                        d.size
                            .map(|v| format!("0x{v:X}"))
                            .unwrap_or_else(|| "?".into()),
                    );
                });
                row.col(|ui| {
                    ui.monospace(d.block_count.to_string());
                });
                row.col(|ui| {
                    ui.monospace(commas(d.transferred_bytes));
                });
                row.col(|ui| {
                    ui.monospace(
                        d.duration_us
                            .map(format_duration_us)
                            .unwrap_or_else(|| "-".into()),
                    );
                });
                row.col(|ui| {
                    ui.monospace(
                        d.throughput_bytes_per_s
                            .map(|v| format!("{} B/s", commas(v as u64)))
                            .unwrap_or_else(|| "-".into()),
                    );
                });
                row.col(|ui| {
                    ui.monospace(
                        d.max_block_length
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "?".into()),
                    );
                });
                row.col(|ui| {
                    let mut status = String::new();
                    if !d.exited_cleanly {
                        status.push_str("NOT EXITED CLEANLY; ");
                    }
                    if d.counter_breaks > 0 {
                        status.push_str(&format!("{} counter breaks; ", d.counter_breaks));
                    }
                    if d.oversized_blocks > 0 {
                        status.push_str(&format!("{} oversized; ", d.oversized_blocks));
                    }
                    if status.is_empty() {
                        ui.colored_label(egui::Color32::LIGHT_GREEN, "ok");
                    } else {
                        ui.colored_label(egui::Color32::LIGHT_RED, status.trim_end_matches("; "));
                    }
                });
            });
        });
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

pub fn messages(app: &mut App, ui: &mut egui::Ui, report: &AnalysisReport) {
    if app.analysis.is_none() {
        ui.label("no trace loaded");
        return;
    }
    if report.summary.uds_messages == 0 {
        ui.colored_label(
            egui::Color32::LIGHT_YELLOW,
            format!(
                "No UDS messages were decoded in this trace ({} CAN frames parsed). \
                 If this is a CAN/J1939-only capture, open the CAN Traffic tab for per-ID analysis.",
                report.summary.frames
            ),
        );
        return;
    }

    // filter bar — the only place `app` is mutated here
    ui.horizontal(|ui| {
        ui.label("Filter:");
        ui.add(
            egui::TextEdit::singleline(&mut app.filter)
                .hint_text("SID, service, payload hex, NRC …")
                .desired_width(320.0),
        );
        ui.checkbox(&mut app.errors_only, "errors / negatives only");
        let count = app.filtered_exchanges().len();
        ui.label(format!("{count} of {} exchanges", report.summary.exchanges));
    });
    ui.separator();

    // Snapshot the mutable pieces; everything below only reads.
    let filtered = app.filtered_exchanges();
    let mut selected = app.selected;

    let Some(analysis) = app.analysis.as_ref() else {
        return;
    };

    let row_h = 18.0;

    // Use vertical split: table on top, detail pane below
    let available_height = ui.available_height().max(300.0);
    let table_height = (available_height * 0.6).max(200.0);
    let detail_height = (available_height * 0.4).min(available_height - table_height).max(100.0);

    // Table section
    ui.horizontal(|ui| {
        ui.strong("Exchanges");
    });
    ui.separator();
    egui::ScrollArea::both()
        .id_salt("exchange_table_scroll")
        .max_height(table_height)
        .show(ui, |ui| {
            TableBuilder::new(ui)
                .id_salt("exchange_table")
                .striped(true)
                .resizable(true)
                .max_scroll_height(table_height - 40.0)
                .column(Column::initial(60.0).at_least(50.0))
                .column(Column::initial(150.0).at_least(120.0))
                .column(Column::initial(250.0).at_least(200.0))
                .column(Column::initial(400.0).at_least(300.0))
                .column(Column::initial(500.0).at_least(400.0))
                .column(Column::initial(100.0).at_least(80.0))
                .header(20.0, |mut header| {
                    for title in ["#", "Time", "Service", "Request", "Response", "Δ"] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(row_h, filtered.len(), |mut row| {
                        let ex_idx = filtered[row.index()];
                        let ex = &analysis.exchanges[ex_idx];
                        let is_selected = selected == Some(ex_idx);

                        row.col(|ui| {
                            let label = ui.selectable_label(is_selected, format!("#{ex_idx}"));
                            if label.clicked() {
                                selected = Some(ex_idx);
                            }
                        });
                        row.col(|ui| {
                            if let Some(req) = &ex.request {
                                ui.monospace(format_timestamp_us(req.start_us()));
                            }
                        });
                        row.col(|ui| {
                            if let Some(req) = &ex.request {
                                ui.monospace(trace_core::uds::tables::describe_sid(req.sid));
                            } else if let Some(resp) = &ex.response {
                                ui.monospace(format!("<unsolicited {}>", resp.service_name()));
                            }
                        });
                        row.col(|ui| {
                            if let Some(req) = &ex.request {
                                let full_text = display::one_line(req);
                                let hover_text = full_text.clone();
                                ui.add(egui::Label::new(egui::RichText::new(full_text)))
                                    .on_hover_text(&hover_text);
                            }
                        });
                        row.col(|ui| match &ex.response {
                            Some(resp) => {
                                let negative = resp.kind == MessageKind::NegativeResponse;
                                let full_text = display::one_line(resp);
                                let hover_text = full_text.clone();
                                if negative {
                                    ui.add(
                                        egui::Label::new(egui::RichText::new(full_text).color(egui::Color32::LIGHT_RED))
                                    ).on_hover_text(&hover_text);
                                } else {
                                    ui.add(egui::Label::new(egui::RichText::new(full_text)))
                                        .on_hover_text(&hover_text);
                                }
                            }
                            None => {
                                if ex.expects_response {
                                    ui.colored_label(egui::Color32::LIGHT_RED, "NO RESPONSE");
                                } else {
                                    ui.label("—");
                                }
                            }
                        });
                        row.col(|ui| {
                            if let Some(delta) = ex.final_response_delta_us() {
                                ui.monospace(format_duration_us(delta));
                            }
                        });
                    });
                });
        });

    ui.add_space(8.0);
    ui.separator();
    ui.horizontal(|ui| {
        ui.strong("Detail (click a row above)");
    });
    ui.separator();

    // Detail section
    egui::ScrollArea::both()
        .id_salt("exchange_detail")
        .max_height(detail_height)
        .show(ui, |ui| {
            match app.selected.and_then(|i| analysis.exchanges.get(i)) {
                None => {
                    ui.weak("Select an exchange (click its #) to see the byte-level detail.");
                }
                Some(ex) => exchange_detail(ui, ex),
            }
        });

    app.selected = selected;
}

pub(crate) fn exchange_detail(ui: &mut egui::Ui, ex: &trace_core::Exchange) {
    if let Some(req) = &ex.request {
        message_block(ui, "Request", req, egui::Color32::from_rgb(140, 200, 255));
    }
    for p in &ex.pending {
        message_block(ui, "responsePending", p, egui::Color32::LIGHT_YELLOW);
    }
    if let Some(resp) = &ex.response {
        let color = if resp.kind == MessageKind::NegativeResponse {
            egui::Color32::LIGHT_RED
        } else {
            egui::Color32::LIGHT_GREEN
        };
        message_block(ui, "Response", resp, color);
    }
    if ex.request.is_none() && ex.response.is_none() {
        ui.label("unsolicited pending notification");
    }

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        if let Some(d) = ex.first_response_delta_us() {
            ui.label(format!("first response: {}", format_duration_us(d)));
        }
        if let Some(d) = ex.final_response_delta_us() {
            ui.label(format!("· final response: {}", format_duration_us(d)));
        }
        if !ex.pending.is_empty() {
            ui.label(format!("· {} responsePending", ex.pending.len()));
        }
    });
}

fn message_block(ui: &mut egui::Ui, title: &str, m: &trace_core::UdsMessage, color: egui::Color32) {
    ui.group(|ui| {
        ui.colored_label(color, format!("{title} — {}", m.service_name()));
        ui.monospace(format!("{}", display::one_line(m)));
        ui.monospace(format!(
            "payload: {}",
            m.tp.payload
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ")
        ));
        ui.horizontal(|ui| {
            ui.weak(format!(
                "{} frame(s){}{}",
                m.tp.frames.len(),
                if m.tp.single_frame {
                    " (single frame)"
                } else {
                    " (segmented)"
                },
                if m.tp.complete { "" } else { " [INCOMPLETE]" },
            ));
        });
        for (i, f) in m.tp.frames.iter().enumerate() {
            let data: Vec<String> = f.data.iter().map(|b| format!("{b:02X}")).collect();
            ui.monospace(format!(
                "  [frame {} / line {:?} / part {}] {}  {:08X}  {}",
                f.seq,
                f.source_line,
                i,
                format_timestamp_us(f.timestamp_us),
                f.id,
                data.join(" ")
            ));
        }
        if !m.tp.issues.is_empty() {
            for issue in &m.tp.issues {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("  ISO-TP {:?}: {}", issue.kind, issue.detail),
                );
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Sessions & Flows
// ---------------------------------------------------------------------------

pub fn sessions(ui: &mut egui::Ui, report: &AnalysisReport) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        if report.summary.uds_messages == 0 {
            ui.colored_label(
                egui::Color32::LIGHT_YELLOW,
                "No UDS diagnostic traffic was detected, so there are no diagnostic sessions, \
                 security-access flows or firmware downloads to show. See the CAN Traffic tab \
                 for generic CAN/J1939 analysis.",
            );
            return;
        }
        section_title(ui, "Diagnostic sessions");
        if report.sessions.is_empty() {
            ui.label("(none observed)");
        }
        for ev in &report.sessions {
            ui.monospace(format!(
                "{}  session {:02X} ({})   P2={} ms   P2*={} (unit {} ms → {} ms)   response in {}",
                format_timestamp_us(ev.timestamp_us),
                ev.session.unwrap_or(0),
                ev.session_name.as_deref().unwrap_or("?"),
                ev.p2_max_ms.map(|v| v.to_string()).unwrap_or("-".into()),
                ev.p2_star_raw.map(|v| v.to_string()).unwrap_or("-".into()),
                report.timing.p2_star_unit_ms,
                ev.p2_star_ms.map(|v| v.to_string()).unwrap_or("-".into()),
                ev.response_delta_us
                    .map(format_duration_us)
                    .unwrap_or_else(|| "-".into()),
            ));
        }

        section_title(ui, "Security access flows");
        if report.security_access.is_empty() {
            ui.label("(none observed)");
        }
        for f in &report.security_access {
            let color = if f.accepted {
                egui::Color32::LIGHT_GREEN
            } else {
                egui::Color32::LIGHT_RED
            };
            ui.colored_label(color, format!("level {}", f.level));
            ui.monospace(format!(
                "  seed request at {}",
                format_timestamp_us(f.seed_request_us)
            ));
            if let Some(seed) = &f.seed {
                ui.monospace(format!("  seed: {seed}"));
            }
            if let Some(delta) = f.seed_response_delta_us {
                ui.monospace(format!("  seed response in {}", format_duration_us(delta)));
            }
            if let Some(t) = f.key_request_us {
                ui.monospace(format!("  key sent at {}", format_timestamp_us(t)));
            }
            if let Some(len) = f.key_length {
                ui.monospace(format!("  key length: {len} bytes"));
            }
            ui.monospace(format!("  outcome: {}", f.outcome));
        }

        section_title(ui, "Download sessions");
        download_table(ui, report);
        ui.add_space(8.0);
        for d in &report.downloads {
            ui.monospace(format!(
                "  #{}: {} bytes in {} → {} (DFI {}, size {}, blocks {})",
                d.index + 1,
                commas(d.transferred_bytes),
                d.duration_us
                    .map(format_duration_us)
                    .unwrap_or_else(|| "-".into()),
                d.throughput_bytes_per_s
                    .map(|v| format!("{} B/s", commas(v as u64)))
                    .unwrap_or_else(|| "-".into()),
                d.data_format_identifier
                    .map(|v| format!("{v:02X}"))
                    .unwrap_or_else(|| "-".into()),
                d.size
                    .map(|v| format!("0x{v:X}"))
                    .unwrap_or_else(|| "?".into()),
                d.block_count,
            ));
        }
    });
}

// ---------------------------------------------------------------------------
// DIDs & DTCs
// ---------------------------------------------------------------------------

pub fn dids_dtc(ui: &mut egui::Ui, report: &AnalysisReport) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        if report.summary.uds_messages == 0 {
            ui.colored_label(
                egui::Color32::LIGHT_YELLOW,
                "No UDS diagnostic traffic was detected. J1939 DM1/DM2 fault codes, if present, \
                 are listed below; see the CAN Traffic tab for per-ID traffic details.",
            );
        }
        section_title(ui, "Data identifier reads");
        if report.did_reads.is_empty() {
            ui.label("(no UDS DID reads in this trace)");
        }
        
        // Compute bytes per read and total bytes from did_history
        let mut bytes_per_read: std::collections::HashMap<u16, usize> = std::collections::HashMap::new();
        let mut total_bytes: std::collections::HashMap<u16, usize> = std::collections::HashMap::new();
        for h in &report.did_history {
            for did_str in &h.dids {
                if let Ok(did) = u16::from_str_radix(did_str.trim_start_matches("0x"), 16) {
                    if let Some(resp) = &h.response {
                        let bytes = resp.payload_hex.split_whitespace().count();
                        *bytes_per_read.entry(did).or_insert(0) = bytes;
                        *total_bytes.entry(did).or_insert(0) += bytes;
                    }
                }
            }
        }
        
        TableBuilder::new(ui)
            .id_salt("did_table")
            .striped(true)
            .resizable(true)
            .column(Column::initial(90.0).at_least(70.0))
            .column(Column::initial(300.0).at_least(240.0))
            .column(Column::initial(80.0).at_least(60.0))
            .column(Column::initial(400.0).at_least(300.0))
            .column(Column::initial(120.0).at_least(100.0))
            .column(Column::initial(120.0).at_least(100.0))
            .column(Column::initial(180.0).at_least(140.0))
            .header(20.0, |mut header| {
                for title in ["DID", "Name", "Type", "Value", "Bytes/Read", "Total Bytes", "Reads"] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(18.0, report.did_reads.len(), |mut row| {
                    let d = &report.did_reads[row.index()];
                    row.col(|ui| {
                        ui.monospace(format!("0x{:04X}", d.did));
                    });
                    row.col(|ui| {
                        ui.label(d.name.clone().unwrap_or_default());
                    });
                    row.col(|ui| {
                        ui.monospace(d.value_type.clone());
                    });
                    row.col(|ui| {
                        let value = if let Some(v) = &d.value_ascii {
                            format!("ascii \"{v}\"")
                        } else if let Some(v) = d.value_u64 {
                            match d.value_type.as_str() {
                                "u8" => format!("{v}"),
                                "u16" => format!("{v}"),
                                "u32" => format!("{v}"),
                                "u64" => format!("{v}"),
                                _ => format!("{v}"),
                            }
                        } else if let Some(v) = &d.last_value_hex {
                            format!("raw {v}")
                        } else {
                            "—".into()
                        };
                        ui.add(egui::Label::new(value).wrap())
                            .on_hover_text(&d.last_value_hex.clone().unwrap_or_default());
                    });
                    row.col(|ui| {
                        let bpr = bytes_per_read.get(&d.did).copied().unwrap_or(0);
                        ui.monospace(bpr.to_string());
                    });
                    row.col(|ui| {
                        let tb = total_bytes.get(&d.did).copied().unwrap_or(0);
                        ui.monospace(tb.to_string());
                    });
                    row.col(|ui| {
                        if d.negatives > 0 {
                            ui.colored_label(
                                egui::Color32::LIGHT_RED,
                                format!("{} (+{} neg)", d.reads, d.negatives),
                            );
                        } else {
                            ui.monospace(format!("{}", d.reads));
                        }
                    });
                });
            });

        section_title(ui, "UDS DTCs");
        if report.dtcs.is_empty() {
            ui.label("(no UDS DTC responses in this trace)");
        }
        for d in &report.dtcs {
            ui.monospace(format!(
                "{}  {}  status {}  {}",
                d.code,
                d.raw_hex,
                d.status
                    .map(|v| format!("{v:02X}"))
                    .unwrap_or_else(|| "--".into()),
                d.name.as_deref().unwrap_or(""),
            ));
        }

        section_title(ui, "J1939 DM1/DM2 fault codes");
        if report.j1939_dtcs.is_empty() {
            ui.label("(no single-frame J1939 DM1/DM2 fault codes in this trace)");
        } else {
            TableBuilder::new(ui)
                .id_salt("j1939_dtc_table")
                .striped(true)
                .resizable(true)
                .column(Column::initial(90.0).at_least(70.0))
                .column(Column::initial(90.0).at_least(70.0))
                .column(Column::initial(90.0).at_least(70.0))
                .column(Column::initial(90.0).at_least(70.0))
                .column(Column::initial(100.0).at_least(80.0))
                .column(Column::initial(100.0).at_least(80.0))
                .column(Column::initial(400.0).at_least(330.0))
                .column(Column::initial(200.0).at_least(150.0))
                .header(20.0, |mut header| {
                    for title in [
                        "Message",
                        "SPN",
                        "FMI",
                        "OC",
                        "Source",
                        "Seen",
                        "Lamps",
                        "First seen",
                    ] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(18.0, report.j1939_dtcs.len(), |mut row| {
                        let d = &report.j1939_dtcs[row.index()];
                        row.col(|ui| {
                            ui.monospace(if d.pgn == 0xFECA { "DM1" } else { "DM2" });
                        });
                        row.col(|ui| {
                            ui.monospace(d.spn.to_string());
                        });
                        row.col(|ui| {
                            ui.monospace(d.fmi.to_string());
                        });
                        row.col(|ui| {
                            ui.monospace(format!("{}{}", d.oc, if d.cm { " CM" } else { "" }));
                        });
                        row.col(|ui| {
                            ui.monospace(format!("0x{:02X}", d.source_address));
                        });
                        row.col(|ui| {
                            ui.monospace(format!("x{}", d.occurrences));
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(&d.lamps).truncate())
                                .on_hover_text(&d.lamps);
                        });
                        row.col(|ui| {
                            ui.monospace(format_timestamp_us(d.first_us));
                        });
                    });
                });
        }
    });
}

// ---------------------------------------------------------------------------
// Anomalies
// ---------------------------------------------------------------------------

pub fn anomalies(ui: &mut egui::Ui, report: &AnalysisReport) {
    let errors = report
        .anomalies
        .iter()
        .filter(|a| a.severity == Severity::Error)
        .count();
    let warnings = report
        .anomalies
        .iter()
        .filter(|a| a.severity == Severity::Warning)
        .count();
    let infos = report
        .anomalies
        .iter()
        .filter(|a| a.severity == Severity::Info)
        .count();

    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.strong(format!("{} anomalies", report.anomalies.len()));
            ui.separator();
            ui.colored_label(egui::Color32::LIGHT_RED, format!("{errors} errors"));
            ui.colored_label(egui::Color32::LIGHT_YELLOW, format!("{warnings} warnings"));
            ui.colored_label(egui::Color32::GRAY, format!("{infos} info"));
        });
        ui.separator();
        if report.summary.uds_messages == 0 {
            ui.colored_label(
                egui::Color32::LIGHT_YELLOW,
                "No UDS diagnostic traffic; the anomalies below are generic CAN traffic checks \
                 (frozen payloads, long gaps, frame-counter gaps).",
            );
        }
        if report.anomalies.is_empty() {
            ui.label("No anomalies detected.");
            return;
        }
        for a in &report.anomalies {
            let (color, tag) = match a.severity {
                Severity::Error => (egui::Color32::LIGHT_RED, "ERROR"),
                Severity::Warning => (egui::Color32::LIGHT_YELLOW, "WARN "),
                Severity::Info => (egui::Color32::GRAY, "INFO "),
            };
            ui.horizontal(|ui| {
                ui.colored_label(color, format!("[{tag}]"));
                let mut text = a.message.clone();
                if let Some(ts) = a.timestamp_us {
                    text.push_str(&format!("  ({})", format_timestamp_us(ts)));
                }
                ui.label(text);
            });
        }
    });
}
