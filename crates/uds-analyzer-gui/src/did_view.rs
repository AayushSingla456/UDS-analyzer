use crate::App;
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use trace_core::{format_timestamp_us, AnalysisReport};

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
    egui::ScrollArea::vertical()
        .id_salt("did_vertical")
        .show(ui, |ui| {
            egui::ScrollArea::horizontal()
                .id_salt("did_horizontal")
                .show(ui, |ui| {
                    let height = ui.available_height().max(100.0);
                    TableBuilder::new(ui)
                        .id_salt("did_history")
                        .striped(true)
                        .max_scroll_height(height)
                .column(Column::exact(45.0))
                .column(Column::exact(130.0))
                .column(Column::exact(160.0))
                .column(Column::exact(110.0))
                .column(Column::exact(110.0))
                .column(Column::exact(130.0))
                .column(Column::exact(230.0))
                .column(Column::exact(260.0))
                .header(22.0, |mut h| {
                    for title in [
                        "#",
                        "Request time",
                        "DID",
                        "Request CAN ID",
                        "Response CAN ID",
                        "Response time",
                        "Result",
                        "Value / raw bytes",
                    ] {
                        h.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, rows.len(), |mut row| {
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
                        let req = r.request.as_ref();
                        let resp = r.response.as_ref();
                        for value in [
                            req.map(|m| format_timestamp_us(m.timestamp_us))
                                .unwrap_or_default(),
                            r.dids.join(", "),
                            req.map(|m| m.can_id.clone()).unwrap_or_default(),
                            resp.map(|m| m.can_id.clone()).unwrap_or_default(),
                            resp.map(|m| format_timestamp_us(m.timestamp_us))
                                .unwrap_or_default(),
                            r.result.clone(),
                            r.interpretation
                                .clone()
                                .or(r.value_hex.clone())
                                .unwrap_or_default(),
                        ] {
                            row.col(|ui| {
                                ui.add(egui::Label::new(&value).truncate())
                                    .on_hover_text(&value);
                            });
                        }
                    });
                });
            });
        });
    egui::ScrollArea::vertical()
        .id_salt("did_detail")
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
                if let Some(a) = &app.analysis {
                    if let Some(ex) = a.exchanges.get(r.exchange_index) {
                        crate::views::exchange_detail(ui, ex);
                    }
                }
            }
        });
}
