use crate::App;
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use trace_core::analysis::{AnalysisReport, CanIdReport};
use trace_core::{format_duration_us, format_timestamp_us};

pub(crate) fn kind_label(c: &CanIdReport) -> String {
    if c.is_diagnostic {
        "UDS diagnostic".into()
    } else if let Some(p) = c.j1939_pgn {
        match &c.j1939_pgn_name {
            Some(name) => format!("J1939 PGN 0x{p:04X} — {name}"),
            None => format!("J1939 PGN 0x{p:04X}"),
        }
    } else if c.extended {
        "29-bit CAN".into()
    } else {
        "11-bit CAN".into()
    }
}

fn j1939_address(c: &CanIdReport) -> String {
    match (c.source_address, c.destination_address) {
        (Some(sa), Some(da)) => format!("SA 0x{sa:02X} → DA 0x{da:02X}"),
        (Some(sa), None) => format!("SA 0x{sa:02X} (broadcast)"),
        _ => String::new(),
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui, report: &AnalysisReport) {
    let filter = app.can_filter.to_lowercase();
    let rows: Vec<&CanIdReport> = report
        .can_traffic
        .iter()
        .filter(|c| {
            if filter.is_empty() {
                return true;
            }
            let pgn_hex = c
                .j1939_pgn
                .map(|p| format!("{p:04X} 0x{p:04X}"))
                .unwrap_or_default();
            let hay = format!(
                "{} {} {} {} {} {}",
                c.id_hex,
                kind_label(c),
                pgn_hex,
                c.source_address
                    .map(|s| format!("{s:02X} 0x{s:02X}"))
                    .unwrap_or_default(),
                if c.is_diagnostic {
                    "uds diagnostic"
                } else {
                    ""
                },
                c.last_payload_hex,
            )
            .to_lowercase();
            hay.contains(&filter)
        })
        .collect();

    ui.horizontal(|ui| {
        ui.label("Filter (CAN ID, PGN, name, payload, UDS):");
        ui.add(
            egui::TextEdit::singleline(&mut app.can_filter)
                .hint_text("0x0C, 0xF004, EEC1, UDS …")
                .desired_width(300.0),
        );
        ui.label(format!(
            "{} of {} CAN IDs",
            rows.len(),
            report.can_traffic.len()
        ));
    });
    ui.label(
        "Per-ID activity for every CAN identifier in the trace, including J1939/raw CAN traffic \
         when no UDS diagnostics are present.",
    );
    ui.separator();

    if rows.is_empty() {
        ui.colored_label(
            egui::Color32::LIGHT_YELLOW,
            "No CAN identifiers match this filter (or the trace has no frames).",
        );
        return;
    }

    let table_height = (ui.available_height() * 0.55).max(120.0);
    egui::ScrollArea::vertical()
        .id_salt("can_traffic_v")
        .show(ui, |ui| {
            egui::ScrollArea::horizontal()
                .id_salt("can_traffic_h")
                .show(ui, |ui| {
                    TableBuilder::new(ui)
                        .id_salt("can_traffic_table")
                        .striped(true)
                        .resizable(true)
                        .max_scroll_height(table_height)
                .column(Column::initial(140.0).at_least(110.0))
                .column(Column::initial(400.0).at_least(330.0))
                .column(Column::initial(100.0).at_least(80.0))
                .column(Column::initial(120.0).at_least(90.0))
                .column(Column::initial(120.0).at_least(90.0))
                .column(Column::initial(110.0).at_least(85.0))
                .column(Column::initial(300.0).at_least(260.0))
                .column(Column::initial(100.0).at_least(75.0))
                .header(22.0, |mut header| {
                    for title in [
                        "CAN ID",
                        "Type / J1939 PGN",
                        "Frames",
                        "Avg gap",
                        "Max gap",
                        "Changes",
                        "Last payload",
                        "Status",
                    ] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(20.0, rows.len(), |mut row| {
                        let c = rows[row.index()];
                        row.col(|ui| {
                            if ui
                                .selectable_label(
                                    app.can_selected == Some((c.extended, c.id)),
                                    &c.id_hex,
                                )
                                .clicked()
                            {
                                app.can_selected = Some((c.extended, c.id));
                            }
                        });
                        row.col(|ui| {
                            let text = kind_label(c);
                            ui.add(egui::Label::new(&text))
                                .on_hover_text(&text);
                        });
                        row.col(|ui| {
                            ui.monospace(c.frames.to_string());
                        });
                        row.col(|ui| {
                            ui.monospace(
                                c.avg_gap_us
                                    .map(format_duration_us)
                                    .unwrap_or_else(|| "-".into()),
                            );
                        });
                        row.col(|ui| {
                            ui.monospace(
                                c.max_gap_us
                                    .map(format_duration_us)
                                    .unwrap_or_else(|| "-".into()),
                            );
                        });
                        row.col(|ui| {
                            ui.monospace(c.payload_changes.to_string());
                        });
                        row.col(|ui| {
                            let payload = if c.last_payload_hex.is_empty() {
                                "—".to_string()
                            } else {
                                c.last_payload_hex.clone()
                            };
                            ui.add(
                                egui::Label::new(egui::RichText::new(&payload).monospace())
                                    .wrap(),
                            )
                            .on_hover_text(&payload);
                        });
                        row.col(|ui| {
                            if c.frozen_payload {
                                ui.colored_label(egui::Color32::LIGHT_YELLOW, "frozen");
                            } else if c.is_diagnostic {
                                ui.colored_label(egui::Color32::from_rgb(140, 200, 255), "UDS");
                            }
                        });
                    });
                });
            });

            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("can_detail")
                .show(ui, |ui| {
                    let selected = app.can_selected.and_then(|(ext, id)| {
                        report
                            .can_traffic
                            .iter()
                            .find(|c| c.extended == ext && c.id == id)
                    });
                    if let Some(c) = selected {
                        ui.strong(format!("{} — {}", c.id_hex, kind_label(c)));
            ui.monospace(format!(
                "{} frames · DLC {} · {} .. {} ({})",
                c.frames,
                c.dlc,
                format_timestamp_us(c.first_us),
                format_timestamp_us(c.last_us),
                format_duration_us(c.last_us.saturating_sub(c.first_us)),
            ));
            ui.monospace(format!(
                "interval: avg {} · min {} · max {}   payload changes: {}",
                c.avg_gap_us.map(format_duration_us).unwrap_or_else(|| "-".into()),
                c.min_gap_us.map(format_duration_us).unwrap_or_else(|| "-".into()),
                c.max_gap_us.map(format_duration_us).unwrap_or_else(|| "-".into()),
                c.payload_changes,
            ));
            if let Some(p) = c.j1939_pgn {
                let addr = j1939_address(c);
                ui.monospace(format!(
                    "J1939 PGN 0x{p:04X}{}   {addr}",
                    c.j1939_pgn_name
                        .as_ref()
                        .map(|n| format!(" — {n}"))
                        .unwrap_or_default()
                ));
                for signal in &c.j1939_signals {
                    ui.monospace(format!("  latest {signal}"));
                }
            }
            ui.monospace(format!(
                "last payload: {}",
                if c.last_payload_hex.is_empty() {
                    "(empty)".to_string()
                } else {
                    c.last_payload_hex.clone()
                }
            ));
            if c.frozen_payload {
                ui.colored_label(
                    egui::Color32::LIGHT_YELLOW,
                    "Payload never changed across this ID's frames — possible frozen signal.",
                );
            }
            if c.is_diagnostic {
                ui.label(
                    "UDS diagnostic identifier — see Messages, DID Timeline and DIDs & DTCs for decoded traffic.",
                );
            }
        }
        });
        });
}
