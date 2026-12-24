use crate::App;
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use trace_core::format_timestamp_us;

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    // Main scroll area for the whole Compare tab
    egui::ScrollArea::vertical()
        .id_salt("diff_main_scroll")
        .show(ui, |ui| {
            // Toolbar
            ui.horizontal(|ui| {
                // Trace A
                ui.group(|ui| {
                    ui.strong("Trace A (Baseline)");
                    ui.horizontal(|ui| {
                        if ui.button("Load Trace A…").clicked() {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("Trace files", &["txt", "log", "asc", "csv"])
                                .add_filter("All files", &["*"])
                                .pick_file()
                            {
                                app.diff_trace_a_path = Some(path.clone());
                                app.diff_analysis_a = None;
                                app.diff_report = None;
                                app.start_diff_load("a");
                            }
                        }
                        if let Some(path) = &app.diff_trace_a_path {
                            ui.label(
                                path.file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default(),
                            );
                            if app.diff_db_a.is_some() {
                                ui.colored_label(egui::Color32::LIGHT_GREEN, "DB loaded");
                            }
                            if ui.button("Load DB A…").clicked() {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("JSON database", &["json"])
                                    .pick_file()
                                {
                                    if let Ok(text) = std::fs::read_to_string(&path) {
                                        if let Ok(db) = trace_core::TraceDb::from_json_str(&text) {
                                            app.diff_db_a = Some(db);
                                            app.diff_db_a_path = Some(path);
                                            if app.diff_analysis_a.is_some() && app.diff_analysis_b.is_some() {
                                                app.reanalyze_diff();
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            ui.colored_label(egui::Color32::GRAY, "no trace loaded");
                        }
                    });
                });

                ui.add_space(8.0);

                // Trace B
                ui.group(|ui| {
                    ui.strong("Trace B (Test)");
                    ui.horizontal(|ui| {
                        if ui.button("Load Trace B…").clicked() {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("Trace files", &["txt", "log", "asc", "csv"])
                                .add_filter("All files", &["*"])
                                .pick_file()
                            {
                                app.diff_trace_b_path = Some(path.clone());
                                app.diff_analysis_b = None;
                                app.diff_report = None;
                                app.start_diff_load("b");
                            }
                        }
                        if let Some(path) = &app.diff_trace_b_path {
                            ui.label(
                                path.file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default(),
                            );
                            if app.diff_db_b.is_some() {
                                ui.colored_label(egui::Color32::LIGHT_GREEN, "DB loaded");
                            }
                            if ui.button("Load DB B…").clicked() {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("JSON database", &["json"])
                                    .pick_file()
                                {
                                    if let Ok(text) = std::fs::read_to_string(&path) {
                                        if let Ok(db) = trace_core::TraceDb::from_json_str(&text) {
                                            app.diff_db_b = Some(db);
                                            app.diff_db_b_path = Some(path);
                                            if app.diff_analysis_a.is_some() && app.diff_analysis_b.is_some() {
                                                app.reanalyze_diff();
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            ui.colored_label(egui::Color32::GRAY, "no trace loaded");
                        }
                    });
                });
            });

            ui.add_space(12.0);

            if app.diff_loading {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new());
                    ui.label("loading diff traces…");
                });
                ui.add_space(12.0);
            }

            if let Some(err) = &app.diff_error {
                ui.colored_label(egui::Color32::LIGHT_RED, err);
                ui.add_space(12.0);
            }

            ui.separator();
            ui.add_space(8.0);

            // Diff report (empty state)
            if app.diff_report.is_none() {
                ui.centered_and_justified(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(40.0);
                        ui.heading("Trace Comparison");
                        ui.add_space(12.0);
                        ui.label("Load two traces (A and B) to compare them.");
                        ui.label("Use the panels above to load Trace A (baseline) and Trace B (test).");
                        ui.add_space(8.0);
                        ui.label("Features:");
                        ui.label("  • Frame count & payload comparison");
                        ui.label("  • DID read comparison (values, timing)");
                        ui.label("  • Timing violations & slow exchanges");
                        ui.label("  • Anomaly comparison");
                        ui.label("  • First divergence detection");
                        ui.label("  • Cross-ECU correlation");
                    });
                });
                return;
            }

            let diff = app.diff_report.as_ref().unwrap();

            // Summary cards
            ui.horizontal(|ui| {
                ui.group(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.strong(if diff.summary.identical { "IDENTICAL" } else { "DIFFERENT" });
                        ui.label(format!("Total: {}", diff.summary.total_differences));
                        ui.colored_label(
                            if diff.summary.critical_differences > 0 {
                                egui::Color32::LIGHT_RED
                            } else {
                                egui::Color32::LIGHT_GREEN
                            },
                            format!("Critical: {}", diff.summary.critical_differences),
                        );
                    });
                });

                ui.group(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.strong("Frames");
                        ui.label(format!("A: {}  |  B: {}", diff.frame_diff.total_a, diff.frame_diff.total_b));
                        if diff.frame_diff.a_only > 0 || diff.frame_diff.b_only > 0 {
                            ui.label(format!("Only A: {}  |  Only B: {}", diff.frame_diff.a_only, diff.frame_diff.b_only));
                        }
                    });
                });

                ui.group(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.strong("DIDs");
                        ui.label(format!("Common: {}", diff.did_diff.common_dids.len()));
                        if !diff.did_diff.dids_only_in_a.is_empty() || !diff.did_diff.dids_only_in_b.is_empty() {
                            ui.label(format!("Only A: {}  |  Only B: {}", diff.did_diff.dids_only_in_a.len(), diff.did_diff.dids_only_in_b.len()));
                        }
                        if !diff.did_diff.value_mismatches.is_empty() {
                            ui.colored_label(egui::Color32::LIGHT_RED, format!("Value mismatches: {}", diff.did_diff.value_mismatches.len()));
                        }
                    });
                });
            });

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);

            // First divergence
            if let Some(first) = &diff.first_divergence {
                ui.group(|ui| {
                    ui.strong("First Divergence");
                    ui.label(format!("Type: {:?}", first.kind));
                    ui.label(&first.description);
                    if let Some(ts) = first.timestamp_a {
                        ui.label(format!("Time A: {}", format_timestamp_us(ts)));
                    }
                    if let Some(ts) = first.timestamp_b {
                        ui.label(format!("Time B: {}", format_timestamp_us(ts)));
                    }
                });
                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);
            }

            // ---- Frame Diff ----
            ui.group(|ui| {
                ui.strong("Frame Diff");
            });
            ui.separator();
            ui.add_space(4.0);
            ui.label(format!("Trace A: {} frames  |  Trace B: {} frames", diff.frame_diff.total_a, diff.frame_diff.total_b));
            ui.label(format!("Common: {}  |  Only A: {}  |  Only B: {}", diff.frame_diff.common, diff.frame_diff.a_only, diff.frame_diff.b_only));
            if !diff.frame_diff.payload_mismatches.is_empty() {
                ui.colored_label(egui::Color32::LIGHT_RED, format!("Payload mismatches: {}", diff.frame_diff.payload_mismatches.len()));
                ui.label("Use CLI for detailed frame-by-frame payload comparison.");
            }
            ui.add_space(12.0);

            // ---- DID Diff ----
            ui.group(|ui| {
                ui.strong("DID Diff");
            });
            ui.separator();
            ui.add_space(4.0);
            ui.label(format!("Trace A reads: {}  |  Trace B reads: {}", diff.did_diff.total_reads_a, diff.did_diff.total_reads_b));
            ui.label(format!("Common DIDs: {}  |  Only A: {}  |  Only B: {}", diff.did_diff.common_dids.len(), diff.did_diff.dids_only_in_a.len(), diff.did_diff.dids_only_in_b.len()));

            if !diff.did_diff.dids_only_in_a.is_empty() {
                ui.label(format!("Only in A: {:?}", diff.did_diff.dids_only_in_a));
            }
            if !diff.did_diff.dids_only_in_b.is_empty() {
                ui.label(format!("Only in B: {:?}", diff.did_diff.dids_only_in_b));
            }

            if !diff.did_diff.value_mismatches.is_empty() {
                ui.colored_label(egui::Color32::LIGHT_RED, format!("Value mismatches: {}", diff.did_diff.value_mismatches.len()));
                ui.add_space(4.0);

                // Table subsection with both scrollbars
                egui::ScrollArea::both()
                    .id_salt("did_value_mismatches_scroll")
                    .max_height(240.0)
                    .show(ui, |ui| {
                        TableBuilder::new(ui)
                            .id_salt("did_value_mismatches")
                            .striped(true)
                            .resizable(true)
                            .max_scroll_height(220.0)
                            .auto_shrink([false, false])
                            .column(Column::initial(80.0).at_least(70.0))
                            .column(Column::initial(80.0).at_least(70.0))
                            .column(Column::initial(300.0).at_least(250.0))
                            .column(Column::initial(300.0).at_least(250.0))
                            .column(Column::initial(400.0).at_least(300.0))
                            .header(22.0, |mut h| {
                                for title in ["DID", "Occurrence", "Value A", "Value B", "Raw A / Raw B"] {
                                    h.col(|ui| { ui.strong(title); });
                                }
                            })
                            .body(|body| {
                                body.rows(22.0, diff.did_diff.value_mismatches.len(), |mut row| {
                                    let idx = row.index();
                                    let m = &diff.did_diff.value_mismatches[idx];
                                    row.col(|ui| { ui.monospace(format!("0x{:04X}", m.did)); });
                                    row.col(|ui| { ui.monospace(m.occurrence_index.to_string()); });
                                    row.col(|ui| { ui.add(egui::Label::new(m.value_a.clone().unwrap_or_default()).wrap()).on_hover_text(m.value_a.clone().unwrap_or_default()); });
                                    row.col(|ui| { ui.add(egui::Label::new(m.value_b.clone().unwrap_or_default()).wrap()).on_hover_text(m.value_b.clone().unwrap_or_default()); });
                                    row.col(|ui| {
                                        let raw = format!("A: {} | B: {}", m.raw_a.clone().unwrap_or_default(), m.raw_b.clone().unwrap_or_default());
                                        let hover = raw.clone();
                                        ui.add(egui::Label::new(raw).wrap()).on_hover_text(&hover);
                                    });
                                });
                            });
                    });
            }

            if !diff.did_diff.timing_mismatches.is_empty() {
                ui.add_space(8.0);
                ui.colored_label(egui::Color32::LIGHT_YELLOW, format!("Timing mismatches: {}", diff.did_diff.timing_mismatches.len()));

                egui::ScrollArea::both()
                    .id_salt("did_timing_mismatches_scroll")
                    .max_height(240.0)
                    .show(ui, |ui| {
                        TableBuilder::new(ui)
                            .id_salt("did_timing_mismatches")
                            .striped(true)
                            .resizable(true)
                            .max_scroll_height(220.0)
                            .auto_shrink([false, false])
                            .column(Column::initial(80.0).at_least(70.0))
                            .column(Column::initial(80.0).at_least(70.0))
                            .column(Column::initial(120.0).at_least(100.0))
                            .column(Column::initial(120.0).at_least(100.0))
                            .column(Column::initial(120.0).at_least(100.0))
                            .column(Column::initial(120.0).at_least(100.0))
                            .column(Column::initial(120.0).at_least(100.0))
                            .header(22.0, |mut h| {
                                for title in ["DID", "Occ", "ΔA (µs)", "ΔB (µs)", "Req A", "Req B", "Diff (µs)"] {
                                    h.col(|ui| { ui.strong(title); });
                                }
                            })
                            .body(|body| {
                                body.rows(22.0, diff.did_diff.timing_mismatches.len(), |mut row| {
                                    let idx = row.index();
                                    let m = &diff.did_diff.timing_mismatches[idx];
                                    row.col(|ui| { ui.monospace(format!("0x{:04X}", m.did)); });
                                    row.col(|ui| { ui.monospace(m.occurrence_index.to_string()); });
                                    row.col(|ui| { ui.monospace(m.delta_a.map_or("-".into(), |d| d.to_string())); });
                                    row.col(|ui| { ui.monospace(m.delta_b.map_or("-".into(), |d| d.to_string())); });
                                    row.col(|ui| { ui.monospace(m.req_time_a.map_or("-".into(), |t| format_timestamp_us(t))); });
                                    row.col(|ui| { ui.monospace(m.req_time_b.map_or("-".into(), |t| format_timestamp_us(t))); });
                                    row.col(|ui| { ui.monospace(m.delta_diff_us.to_string()); });
                                });
                            });
                    });
            }
            ui.add_space(12.0);

            // ---- Timing Diff ----
            ui.group(|ui| {
                ui.strong("Timing Diff");
            });
            ui.separator();
            ui.add_space(4.0);
            ui.label(format!("P2 violations: A={} B={}", diff.timing_diff.p2_violations_a, diff.timing_diff.p2_violations_b));
            ui.label(format!("P2* violations: A={} B={}", diff.timing_diff.p2_star_violations_a, diff.timing_diff.p2_star_violations_b));
            ui.label(format!("Implausibly fast: A={} B={}", diff.timing_diff.implausibly_fast_a, diff.timing_diff.implausibly_fast_b));

            if !diff.timing_diff.slowest_exchanges_diff.is_empty() {
                ui.add_space(4.0);
                ui.label("Slow exchange timing differences:");

                egui::ScrollArea::both()
                    .id_salt("timing_diff_slow_scroll")
                    .max_height(240.0)
                    .show(ui, |ui| {
                        TableBuilder::new(ui)
                            .id_salt("timing_diff_slow")
                            .striped(true)
                            .resizable(true)
                            .max_scroll_height(220.0)
                            .auto_shrink([false, false])
                            .column(Column::initial(200.0).at_least(150.0))
                            .column(Column::initial(100.0).at_least(80.0))
                            .column(Column::initial(100.0).at_least(80.0))
                            .column(Column::initial(100.0).at_least(80.0))
                            .column(Column::initial(300.0).at_least(250.0))
                            .header(22.0, |mut h| {
                                for title in ["Service", "ΔA (µs)", "ΔB (µs)", "Diff (µs)", "Time A / Time B"] {
                                    h.col(|ui| { ui.strong(title); });
                                }
                            })
                            .body(|body| {
                                body.rows(22.0, diff.timing_diff.slowest_exchanges_diff.len(), |mut row| {
                                    let idx = row.index();
                                    let d = &diff.timing_diff.slowest_exchanges_diff[idx];
                                    row.col(|ui| { ui.monospace(&d.service); });
                                    row.col(|ui| { ui.monospace(d.delta_a.map_or("-".into(), |v| v.to_string())); });
                                    row.col(|ui| { ui.monospace(d.delta_b.map_or("-".into(), |v| v.to_string())); });
                                    row.col(|ui| { ui.monospace(d.delta_diff_us.to_string()); });
                                    row.col(|ui| {
                                        let t = format!("{} / {}",
                                            d.timestamp_a.map_or("-".into(), |t| format_timestamp_us(t)),
                                            d.timestamp_b.map_or("-".into(), |t| format_timestamp_us(t))
                                        );
                                        ui.monospace(t);
                                    });
                                });
                            });
                    });
            }
            ui.add_space(12.0);

            // ---- Anomaly Diff ----
            ui.group(|ui| {
                ui.strong("Anomaly Diff");
            });
            ui.separator();
            ui.add_space(4.0);
            ui.label(format!("Trace A: {} anomalies  |  Trace B: {} anomalies", diff.anomaly_diff.total_a, diff.anomaly_diff.total_b));
            ui.label(format!("Common: {}  |  Only A: {}  |  Only B: {}", diff.anomaly_diff.common_kinds.len(), diff.anomaly_diff.only_in_a.len(), diff.anomaly_diff.only_in_b.len()));
            ui.label(format!("Severity changes: {}", diff.anomaly_diff.severity_changes.len()));

            if !diff.anomaly_diff.only_in_a.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(egui::Color32::LIGHT_BLUE, format!("Only in A: {:?}", diff.anomaly_diff.only_in_a));
            }
            if !diff.anomaly_diff.only_in_b.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(egui::Color32::LIGHT_YELLOW, format!("Only in B: {:?}", diff.anomaly_diff.only_in_b));
            }
            if !diff.anomaly_diff.severity_changes.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(egui::Color32::LIGHT_RED, "Severity changes:");
                for c in &diff.anomaly_diff.severity_changes {
                    ui.label(format!("  {}: {:?} -> {:?}", c.kind, c.severity_a, c.severity_b));
                }
            }
            ui.add_space(12.0);

            // ---- All Divergences ----
            if !diff.all_divergences.is_empty() {
                ui.group(|ui| {
                    ui.strong(format!("All Divergences ({})", diff.all_divergences.len()));
                });
                ui.separator();
                ui.add_space(4.0);

                egui::ScrollArea::both()
                    .id_salt("all_divergences_scroll")
                    .max_height(240.0)
                    .show(ui, |ui| {
                        TableBuilder::new(ui)
                            .id_salt("all_divergences")
                            .striped(true)
                            .resizable(true)
                            .max_scroll_height(220.0)
                            .auto_shrink([false, false])
                            .column(Column::initial(50.0).at_least(40.0))
                            .column(Column::initial(120.0).at_least(100.0))
                            .column(Column::initial(600.0).at_least(400.0))
                            .header(22.0, |mut h| {
                                for title in ["#", "Kind", "Description"] {
                                    h.col(|ui| { ui.strong(title); });
                                }
                            })
                            .body(|body| {
                                body.rows(22.0, diff.all_divergences.len(), |mut row| {
                                    let idx = row.index();
                                    let d = &diff.all_divergences[idx];
                                    row.col(|ui| { ui.monospace((idx + 1).to_string()); });
                                    row.col(|ui| { ui.monospace(format!("{:?}", d.kind)); });
                                    row.col(|ui| { ui.add(egui::Label::new(&d.description).wrap()).on_hover_text(&d.description); });
                                });
                            });
                    });
            }
            ui.add_space(12.0);

            // ---- Cross-ECU Correlations ----
            if !diff.cross_ecu_links.is_empty() {
                ui.group(|ui| {
                    ui.strong(format!("Cross-ECU Correlations ({})", diff.cross_ecu_links.len()));
                });
                ui.separator();
                ui.add_space(4.0);

                egui::ScrollArea::both()
                    .id_salt("cross_ecu_links_scroll")
                    .max_height(200.0)
                    .show(ui, |ui| {
                        TableBuilder::new(ui)
                            .id_salt("cross_ecu_links")
                            .striped(true)
                            .resizable(true)
                            .max_scroll_height(180.0)
                            .auto_shrink([false, false])
                            .column(Column::initial(150.0).at_least(120.0))
                            .column(Column::initial(150.0).at_least(120.0))
                            .column(Column::initial(150.0).at_least(120.0))
                            .column(Column::initial(80.0).at_least(70.0))
                            .column(Column::initial(400.0).at_least(300.0))
                            .header(22.0, |mut h| {
                                for title in ["ECU A", "ECU B", "Type", "Confidence", "Description"] {
                                    h.col(|ui| { ui.strong(title); });
                                }
                            })
                            .body(|body| {
                                body.rows(22.0, diff.cross_ecu_links.len(), |mut row| {
                                    let idx = row.index();
                                    let l = &diff.cross_ecu_links[idx];
                                    row.col(|ui| { ui.monospace(&l.ecu_a); });
                                    row.col(|ui| { ui.monospace(&l.ecu_b); });
                                    row.col(|ui| { ui.monospace(format!("{:?}", l.correlation_type)); });
                                    row.col(|ui| { ui.monospace(format!("{:.0}%", l.confidence * 100.0)); });
                                    row.col(|ui| { ui.add(egui::Label::new(&l.description).wrap()).on_hover_text(&l.description); });
                                });
                            });
                    });
            }

            ui.add_space(24.0);
        });
}
