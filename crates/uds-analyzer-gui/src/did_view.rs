use crate::App;
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use trace_core::{format_timestamp_us, format_duration_us, AnalysisReport};

fn service_type_name(req: &trace_core::UdsMessage) -> String {
    match req.sid {
        0x22 => "Read request".to_string(),
        0x2E => "Write request".to_string(),
        0x10 => "Session control".to_string(),
        0x11 => "ECU reset".to_string(),
        0x14 => "Clear DTC".to_string(),
        0x19 => "Read DTC".to_string(),
        0x27 => "Security access".to_string(),
        0x28 => "Communication control".to_string(),
        0x31 => "Routine control".to_string(),
        0x34 => "Request download".to_string(),
        0x36 => "Transfer data".to_string(),
        0x37 => "Request transfer exit".to_string(),
        0x3E => "Tester present".to_string(),
        _ => format!("SID 0x{:02X}", req.sid),
    }
}

fn response_payload_hex(resp: &trace_core::UdsMessage) -> String {
    resp.tp.payload
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn show(app: &mut App, ui: &mut egui::Ui, report: &AnalysisReport) {
    ui.horizontal(|ui| {
        ui.label("DID / CAN ID / name / result:");
        ui.text_edit_singleline(&mut app.did_filter);
        ui.checkbox(&mut app.did_response_order, "Response arrival order");
    });
    ui.label(
        "Every read is retained. Select # for complete payloads and original CAN frame counters.",
    );
    let filter = app.did_filter.to_lowercase();
    let mut rows: Vec<_> = report
        .did_history
        .iter()
        .filter(|r| {
            format!(
                "{} {} {} {} {}",
                r.dids.join(" "),
                r.names.join(" "),
                r.result,
                r.request.as_ref().map(|m| m.can_id.as_str()).unwrap_or(""),
                r.response.as_ref().map(|m| m.can_id.as_str()).unwrap_or("")
            )
            .to_lowercase()
            .contains(&filter)
        })
        .collect();
    if app.did_response_order {
        rows.sort_by_key(|r| r.response_order.unwrap_or(usize::MAX));
    }
    ui.label(format!("{} occurrences", rows.len()));
    if rows.is_empty() {
        let message = if report.summary.uds_messages == 0 {
            "No UDS diagnostic traffic was detected in this trace, so there are no DID reads. \
             See the Overview and CAN Traffic tabs for generic CAN/J1939 analysis."
        } else {
            "No ReadDataByIdentifier (0x22) exchanges found in this trace. \
             Check the Overview tab for the CAN ID detection method and CAN traffic summary."
        };
        ui.colored_label(egui::Color32::LIGHT_YELLOW, message);
    }

    // Use vertical split: table on top, detail pane below
    let available_height = ui.available_height().max(300.0);
    let table_height = (available_height * 0.6).max(200.0);
    let detail_height = (available_height * 0.4).min(available_height - table_height).max(100.0);

    // Table section
    ui.horizontal(|ui| {
        ui.strong("DID History");
    });
    ui.separator();
    egui::ScrollArea::both()
        .id_salt("did_table_scroll")
        .max_height(table_height)
        .show(ui, |ui| {
            TableBuilder::new(ui)
                .id_salt("did_history")
                .striped(true)
                .resizable(true)
                .max_scroll_height(table_height - 40.0)
                .column(Column::exact(45.0))    // #
                .column(Column::exact(130.0))   // Request time
                .column(Column::exact(130.0))   // Service type
                .column(Column::exact(160.0))   // DID
                .column(Column::exact(110.0))   // Request CAN ID
                .column(Column::exact(110.0))   // Response CAN ID
                .column(Column::exact(130.0))   // Response time
                .column(Column::exact(90.0))    // Req-Resp time
                .column(Column::exact(80.0))    // Resp bytes
                .column(Column::exact(200.0))   // Result
                .column(Column::initial(500.0).at_least(400.0))  // Value (Interpreted)
                .column(Column::initial(800.0).at_least(600.0))  // Raw Response Bytes
                .header(24.0, |mut h| {
                    for title in [
                        "#",
                        "Request time",
                        "Service type",
                        "DID",
                        "Request CAN ID",
                        "Response CAN ID",
                        "Response time",
                        "Δ (req→resp)",
                        "Resp bytes",
                        "Result",
                        "Value (Interpreted)",
                        "Raw Response Bytes",
                    ] {
                        h.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(32.0, rows.len(), |mut row| {
                        let r = rows[row.index()];
                        row.col(|ui| {
                            if ui
                                .selectable_label(
                                    app.selected == Some(r.exchange_index),
                                    r.order.to_string(),
                                )
                                .clicked()
                            {
                                app.selected = Some(r.exchange_index);
                            }
                        });
                        
                        let (service_type, req_resp_delta, resp_byte_count, raw_response_hex) = if let Some(a) = &app.analysis {
                            if let Some(ex) = a.exchanges.get(r.exchange_index) {
                                let req_msg = ex.request.as_ref();
                                let resp_msg = ex.response.as_ref();
                                
                                let st = req_msg.map(|m| service_type_name(m)).unwrap_or_default();
                                
                                let delta = req_msg.as_ref().and_then(|req| {
                                    resp_msg.as_ref().map(|resp| {
                                        resp.tp.start.timestamp_us.saturating_sub(req.tp.start.timestamp_us)
                                    })
                                });
                                
                                let (byte_count, raw_hex) = resp_msg.map(|m| {
                                    (m.tp.payload.len().to_string(), response_payload_hex(m))
                                }).unwrap_or((String::new(), String::new()));
                                
                                (st, delta, byte_count, raw_hex)
                            } else {
                                (String::new(), None, String::new(), String::new())
                            }
                        } else {
                            (String::new(), None, String::new(), String::new())
                        };
                        
                        for value in [
                            r.request.as_ref().map(|m| format_timestamp_us(m.timestamp_us)).unwrap_or_default(),
                            service_type,
                            r.dids.join(", "),
                            r.request.as_ref().map(|m| m.can_id.clone()).unwrap_or_default(),
                            r.response.as_ref().map(|m| m.can_id.clone()).unwrap_or_default(),
                            r.response.as_ref().map(|m| format_timestamp_us(m.timestamp_us)).unwrap_or_default(),
                            req_resp_delta.map(|d| format_duration_us(d)).unwrap_or_default(),
                            resp_byte_count,
                            r.result.clone(),
                            r.interpretation.clone().or(r.value_hex.clone()).unwrap_or_default(),
                            raw_response_hex,
                        ] {
                            row.col(|ui| {
                                ui.add(egui::Label::new(&value).wrap())
                                    .on_hover_text(&value);
                            });
                        }
                    });
                });
        });

    ui.add_space(8.0);
    ui.separator();
    ui.horizontal(|ui| {
        ui.strong("Detail (click a row above)");
    });
    ui.separator();

    // Detail section - always visible with fixed height
    egui::ScrollArea::both()
        .id_salt("did_detail")
        .max_height(detail_height)
        .show(ui, |ui| {
            if let Some(r) = report
                .did_history
                .iter()
                .find(|r| Some(r.exchange_index) == app.selected)
            {
                ui.label(format!(
                    "{} — {} | response order: {:?} | elapsed: {:?} µs",
                    r.dids.join(", "),
                    r.names.join(", "),
                    r.response_order,
                    r.elapsed_us
                ));
                ui.separator();
                if let Some(a) = &app.analysis {
                    if let Some(ex) = a.exchanges.get(r.exchange_index) {
                        crate::views::exchange_detail(ui, ex);
                    }
                }
            } else {
                ui.weak("Select a row in the table above to see byte-level detail here.");
            }
        });
}