use crate::App;
use eframe::egui;
use trace_core::format_timestamp_us;

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    // Wrap everything in a vertical scroll area
    egui::ScrollArea::vertical()
        .id_salt("rca_main_scroll")
        .show(ui, |ui| {
            // Toolbar - Load trace
            ui.group(|ui| {
                ui.strong("Root Cause Analysis");
                ui.horizontal(|ui| {
                    if ui.button("Load Trace…").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("Trace files", &["txt", "log", "asc", "csv"])
                            .add_filter("All files", &["*"])
                            .pick_file()
                        {
                            app.rca_trace_path = Some(path.clone());
                            app.rca_compared_path = None;
                            app.rca_report = None;
                            app.rca_analysis = None;
                            app.rca_analysis_compared = None;
                            app.start_rca_load("main");
                        }
                    }
                    if let Some(path) = &app.rca_trace_path {
                        ui.label(
                            path.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        );
                        if app.rca_db.is_some() {
                            ui.colored_label(egui::Color32::LIGHT_GREEN, "DB loaded");
                        }
                        if ui.button("Load DB…").clicked() {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("JSON database", &["json"])
                                .pick_file()
                            {
                                if let Ok(text) = std::fs::read_to_string(&path) {
                                    if let Ok(db) = trace_core::TraceDb::from_json_str(&text) {
                                        app.rca_db = Some(db);
                                        if app.rca_analysis.is_some() {
                                            app.reanalyze_rca();
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        ui.colored_label(egui::Color32::GRAY, "no trace loaded");
                    }

                    ui.separator();

                    // Optional compared trace
                    if ui.button("Load Compared Trace…").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("Trace files", &["txt", "log", "asc", "csv"])
                            .add_filter("All files", &["*"])
                            .pick_file()
                        {
                            app.rca_compared_path = Some(path.clone());
                            app.rca_report = None;
                            app.rca_analysis_compared = None;
                            app.start_rca_load("compared");
                        }
                    }
                    if let Some(path) = &app.rca_compared_path {
                        ui.label(
                            path.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        );
                        if app.rca_db_compared.is_some() {
                            ui.colored_label(egui::Color32::LIGHT_GREEN, "DB loaded");
                        }
                        if ui.button("Load DB Compared…").clicked() {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("JSON database", &["json"])
                                .pick_file()
                            {
                                if let Ok(text) = std::fs::read_to_string(&path) {
                                    if let Ok(db) = trace_core::TraceDb::from_json_str(&text) {
                                        app.rca_db_compared = Some(db);
                                        if app.rca_analysis_compared.is_some() {
                                            app.reanalyze_rca();
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        ui.colored_label(egui::Color32::GRAY, "no compared trace");
                    }
                });
            });

            ui.add_space(12.0);

            if app.rca_loading {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new());
                    ui.label("loading RCA analysis…");
                });
                ui.add_space(12.0);
            }

            if let Some(err) = &app.rca_error {
                ui.colored_label(egui::Color32::LIGHT_RED, err);
                ui.add_space(12.0);
            }

            ui.separator();
            ui.add_space(8.0);

            // Empty state
            if app.rca_report.is_none() {
                ui.centered_and_justified(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(40.0);
                        ui.heading("Root Cause Analysis");
                        ui.add_space(12.0);
                        ui.label("Load a trace file to perform root cause analysis.");
                        ui.label("Optionally load a second trace for comparative analysis.");
                        ui.add_space(8.0);
                        ui.label("Features:");
                        ui.label("  • Correlates anomalies, timing issues, and DID mismatches");
                        ui.label("  • Builds causal chains from root cause to symptoms");
                        ui.label("  • Identifies probable root causes with confidence scores");
                        ui.label("  • Suggests fixes for each root cause");
                    });
                });
                return;
            }

            let rca = app.rca_report.as_ref().unwrap();

            // Summary cards
            ui.horizontal(|ui| {
                ui.group(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.strong("Evidence");
                        ui.label(format!("{}", rca.summary.total_evidence));
                    });
                });
                ui.group(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.strong("Root Causes");
                        ui.label(format!("{}", rca.summary.total_root_causes));
                    });
                });
                ui.group(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.strong("Causal Chains");
                        ui.label(format!("{}", rca.summary.total_causal_chains));
                    });
                });
                ui.group(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.strong("Critical");
                        ui.colored_label(
                            if rca.summary.critical_root_causes > 0 {
                                egui::Color32::LIGHT_RED
                            } else {
                                egui::Color32::LIGHT_GREEN
                            },
                            format!("{}", rca.summary.critical_root_causes),
                        );
                    });
                });
            });

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);

            // Top root cause highlight
            if let Some(top) = &rca.summary.top_root_cause {
                ui.group(|ui| {
                    ui.strong("Top Root Cause");
                    ui.label(top);
                });
                ui.add_space(8.0);
            }

            // Root Causes section
            ui.group(|ui| {
                ui.strong("Root Causes");
            });
            ui.separator();
            ui.add_space(4.0);

            if rca.root_causes.is_empty() {
                ui.label("No root causes identified.");
            } else {
                for rc in &rca.root_causes {
                    let sev_color = if rc.confidence >= 0.7 {
                        egui::Color32::LIGHT_RED
                    } else if rc.confidence >= 0.5 {
                        egui::Color32::from_rgb(255, 200, 0)
                    } else {
                        egui::Color32::LIGHT_GREEN
                    };
                    let sev_label = if rc.confidence >= 0.7 { "CRITICAL" } else if rc.confidence >= 0.5 { "HIGH" } else { "MEDIUM" };

                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.colored_label(sev_color, format!("[{}]", sev_label));
                            ui.strong(&rc.title);
                            ui.label(format!("(confidence: {:.0}%)", rc.confidence * 100.0));
                        });
                        ui.label(&rc.description);
                        if let Some(ts) = rc.timestamp_us {
                            ui.label(format!("Time: {}", format_timestamp_us(ts)));
                        }
                        if let Some(did) = rc.did {
                            ui.label(format!("DID: 0x{:04X}", did));
                        }
                        if let Some(svc) = &rc.service {
                            ui.label(format!("Service: {svc}"));
                        }
                        if let Some(fix) = &rc.suggested_fix {
                            ui.colored_label(egui::Color32::LIGHT_BLUE, format!("Fix: {fix}"));
                        }
                        if !rc.chains.is_empty() {
                            ui.label(format!("Causal chains: {}", rc.chains.join(", ")));
                        }
                    });
                    ui.add_space(4.0);
                }
            }

            ui.add_space(12.0);

            // Causal Chains section
            if !rca.causal_chains.is_empty() {
                ui.group(|ui| {
                    ui.strong("Causal Chains");
                });
                ui.separator();
                ui.add_space(4.0);

                for cc in &rca.causal_chains {
                    ui.group(|ui| {
                        ui.strong(&cc.description);
                        ui.label(format!("Confidence: {:.0}%", cc.total_confidence * 100.0));
                        for link in &cc.links {
                            ui.horizontal(|ui| {
                                ui.monospace(&link.from_id);
                                ui.colored_label(egui::Color32::LIGHT_YELLOW, format!("[{:?}]", link.link_type));
                                ui.monospace(&link.to_id);
                            });
                            ui.label(format!("  {}", link.description));
                        }
                    });
                    ui.add_space(4.0);
                }

                ui.add_space(12.0);
            }

            // Evidence section
            ui.group(|ui| {
                ui.strong("Evidence Details");
            });
            ui.separator();
            ui.add_space(4.0);

            if rca.evidence.is_empty() {
                ui.label("No evidence collected.");
            } else {
                let height = (rca.evidence.len() as f32 * 22.0).min(300.0) + 44.0;
                egui_extras::TableBuilder::new(ui)
                    .id_salt("rca_evidence")
                    .striped(true)
                    .resizable(true)
                    .max_scroll_height(height)
                    .auto_shrink([false, false])
                    .column(egui_extras::Column::initial(60.0).at_least(50.0))
                    .column(egui_extras::Column::initial(100.0).at_least(80.0))
                    .column(egui_extras::Column::initial(300.0).at_least(200.0))
                    .column(egui_extras::Column::initial(100.0).at_least(80.0))
                    .column(egui_extras::Column::remainder())
                    .header(22.0, |mut h| {
                        for title in ["ID", "Type", "Description", "Time", "Confidence"] {
                            h.col(|ui| { ui.strong(title); });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, rca.evidence.len(), |mut row| {
                            let idx = row.index();
                            let e = &rca.evidence[idx];
                            let ts = e.timestamp_us.map(|t| format_timestamp_us(t)).unwrap_or_else(|| "-".to_string());
                            row.col(|ui| { ui.monospace(&e.id); });
                            row.col(|ui| { ui.monospace(format!("{:?}", e.r#type)); });
                            row.col(|ui| { ui.add(egui::Label::new(&e.description).wrap()).on_hover_text(&e.description); });
                            row.col(|ui| { ui.monospace(&ts); });
                            row.col(|ui| { ui.monospace(format!("{:.0}%", e.confidence * 100.0)); });
                        });
                    });
            }

            ui.add_space(24.0);
        });
}
