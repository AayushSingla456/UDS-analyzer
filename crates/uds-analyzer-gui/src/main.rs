#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod can_view;
mod diff_view;
mod rca_view;
mod did_view;
mod views;

use std::path::PathBuf;
use std::sync::mpsc;

use eframe::egui;
use trace_core::{AnalysisConfig, TraceAnalysis, TraceDb};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Messages,
    Sessions,
    DidsDtc,
    DidHistory,
    CanTraffic,
    Anomalies,
    Diff,
    Rca,
}

enum LoadResult {
    Ok(Box<TraceAnalysis>),
    Err(String),
}

struct App {
    trace_path: Option<PathBuf>,
    db_path: Option<PathBuf>,
    db: Option<TraceDb>,
    analysis: Option<Box<TraceAnalysis>>,
    report: Option<trace_core::AnalysisReport>,
    loading: bool,
    load_rx: Option<mpsc::Receiver<LoadResult>>,
    error: Option<String>,
    tab: Tab,
    // message list state
    filter: String,
    errors_only: bool,
    did_filter: String,
    did_response_order: bool,
    can_filter: String,
    can_selected: Option<(bool, u32)>,
    selected: Option<usize>,
    filter_cache: Option<(String, bool, Vec<usize>)>,
    // analysis config
    p2_star_unit: Option<u32>,
    // diff state
    diff_trace_a_path: Option<PathBuf>,
    diff_trace_b_path: Option<PathBuf>,
    diff_db_a_path: Option<PathBuf>,
    diff_db_b_path: Option<PathBuf>,
    diff_db_a: Option<TraceDb>,
    diff_db_b: Option<TraceDb>,
    diff_analysis_a: Option<Box<TraceAnalysis>>,
    diff_analysis_b: Option<Box<TraceAnalysis>>,
    diff_report: Option<trace_core::analysis::DiffReport>,
    diff_loading: bool,
    diff_load_rx: Option<mpsc::Receiver<DiffLoadResult>>,
    diff_error: Option<String>,
    // rca state
    rca_trace_path: Option<PathBuf>,
    rca_compared_path: Option<PathBuf>,
    rca_db: Option<TraceDb>,
    rca_db_compared: Option<TraceDb>,
    rca_analysis: Option<Box<TraceAnalysis>>,
    rca_analysis_compared: Option<Box<TraceAnalysis>>,
    rca_report: Option<trace_core::analysis::RcaReport>,
    rca_loading: bool,
    rca_load_rx: Option<mpsc::Receiver<RcaLoadResult>>,
    rca_error: Option<String>,
}

enum DiffLoadResult {
    Ok(String, Box<trace_core::TraceAnalysis>),
    Err(String),
}

enum RcaLoadResult {
    Ok(String, Box<trace_core::TraceAnalysis>),
    Err(String),
}

impl Default for App {
    fn default() -> Self {
        Self {
            trace_path: None,
            db_path: None,
            db: None,
            analysis: None,
            report: None,
            loading: false,
            load_rx: None,
            error: None,
            tab: Tab::Overview,
            filter: String::new(),
            errors_only: false,
            did_filter: String::new(),
            did_response_order: false,
            can_filter: String::new(),
            can_selected: None,
            selected: None,
            filter_cache: None,
            p2_star_unit: None,
            diff_trace_a_path: None,
            diff_trace_b_path: None,
            diff_db_a_path: None,
            diff_db_b_path: None,
            diff_db_a: None,
            diff_db_b: None,
            diff_analysis_a: None,
            diff_analysis_b: None,
            diff_report: None,
            diff_loading: false,
            diff_load_rx: None,
            diff_error: None,
            rca_trace_path: None,
            rca_compared_path: None,
            rca_db: None,
            rca_db_compared: None,
            rca_analysis: None,
            rca_analysis_compared: None,
            rca_report: None,
            rca_loading: false,
            rca_load_rx: None,
            rca_error: None,
        }
    }
}

impl App {
    fn start_load(&mut self) {
        let Some(path) = self.trace_path.clone() else {
            return;
        };
        self.loading = true;
        self.error = None;
        self.selected = None;
        self.can_selected = None;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = match trace_core::analyze_file(&path) {
                Ok(analysis) => LoadResult::Ok(Box::new(analysis)),
                Err(e) => LoadResult::Err(format!("{}: {e}", path.display())),
            };
            let _ = tx.send(result);
        });
        self.load_rx = Some(rx);
    }

    /// Re-runs the (fast) analysis stage over the loaded trace.
    fn reanalyze(&mut self) {
        let Some(analysis) = self.analysis.as_ref() else {
            self.report = None;
            return;
        };
        let config = AnalysisConfig {
            p2_star_unit_ms: self.p2_star_unit,
            ..Default::default()
        };
        self.report = Some(trace_core::analysis::analyze(
            analysis,
            self.db.as_ref(),
            &config,
        ));
        self.selected = None;
        self.can_selected = None;
        self.filter_cache = None;
    }

    fn poll_load(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.load_rx.take() else {
            return;
        };
        match rx.try_recv() {
            Ok(LoadResult::Ok(analysis)) => {
                self.analysis = Some(analysis);
                self.loading = false;
                self.reanalyze();
            }
            Ok(LoadResult::Err(msg)) => {
                self.loading = false;
                self.error = Some(msg);
            }
            Err(mpsc::TryRecvError::Empty) => {
                // still working — keep polling
                self.load_rx = Some(rx);
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.loading = false;
                self.error = Some("loader thread died unexpectedly".into());
            }
        }
    }

    /// Exchange indices matching the current filter (cached).
    fn filtered_exchanges(&mut self) -> Vec<usize> {
        let key = (self.filter.clone(), self.errors_only);
        if let Some((k0, k1, cached)) = &self.filter_cache {
            if *k0 == key.0 && *k1 == key.1 {
                return cached.clone();
            }
        }
        let Some(analysis) = &self.analysis else {
            return Vec::new();
        };
        let text = key.0.to_lowercase();
        let mut out = Vec::new();
        for (i, ex) in analysis.exchanges.iter().enumerate() {
            if self.errors_only {
                let unanswered = ex.expects_response && ex.response.is_none();
                let negative = ex
                    .response
                    .as_ref()
                    .is_some_and(|r| r.kind == trace_core::MessageKind::NegativeResponse);
                let alarming_pending = ex.pending.iter().any(|p| p.nrc == Some(0x78));
                if !(unanswered || negative || alarming_pending) {
                    continue;
                }
            }
            if !text.is_empty() {
                let mut hay = String::new();
                if let Some(req) = &ex.request {
                    hay.push_str(&trace_core::uds::display::one_line(req));
                    hay.push(' ');
                }
                if let Some(resp) = &ex.response {
                    hay.push_str(&trace_core::uds::display::one_line(resp));
                }
                if !hay.to_lowercase().contains(&text) {
                    continue;
                }
            }
            out.push(i);
        }
        self.filter_cache = Some((key.0, key.1, out.clone()));
        out
    }

    // ---- diff methods ------------------------------------------------------
    fn start_diff_load(&mut self, which: &str) {
        let path = match which {
            "a" => self.diff_trace_a_path.clone(),
            "b" => self.diff_trace_b_path.clone(),
            _ => None,
        };
        let Some(path) = path else { return };
        
        self.diff_loading = true;
        self.diff_error = None;
        let (tx, rx) = mpsc::channel();
        let which = which.to_string();
        std::thread::spawn(move || {
            let result = match trace_core::analyze_file(&path) {
                Ok(analysis) => DiffLoadResult::Ok(which, Box::new(analysis)),
                Err(e) => DiffLoadResult::Err(format!("{}: {e}", path.display())),
            };
            let _ = tx.send(result);
        });
        self.diff_load_rx = Some(rx);
    }

    fn poll_diff_load(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.diff_load_rx.take() else { return };
        match rx.try_recv() {
            Ok(DiffLoadResult::Ok(which, analysis)) => {
                match which.as_str() {
                    "a" => self.diff_analysis_a = Some(analysis),
                    "b" => self.diff_analysis_b = Some(analysis),
                    _ => {}
                }
                self.diff_loading = false;
                self.reanalyze_diff();
            }
            Ok(DiffLoadResult::Err(msg)) => {
                self.diff_loading = false;
                self.diff_error = Some(msg);
            }
            Err(mpsc::TryRecvError::Empty) => {
                self.diff_load_rx = Some(rx);
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.diff_loading = false;
                self.diff_error = Some("diff loader thread died unexpectedly".into());
            }
        }
    }

    fn reanalyze_diff(&mut self) {
        if self.diff_analysis_a.is_none() || self.diff_analysis_b.is_none() {
            return;
        }
        let config = AnalysisConfig {
            p2_star_unit_ms: self.p2_star_unit,
            ..Default::default()
        };
        let report_a = trace_core::analysis::analyze(
            self.diff_analysis_a.as_ref().unwrap(),
            self.diff_db_a.as_ref(),
            &config,
        );
        let report_b = trace_core::analysis::analyze(
            self.diff_analysis_b.as_ref().unwrap(),
            self.diff_db_b.as_ref(),
            &config,
        );
        self.diff_report = Some(trace_core::analysis::compare_reports(
            &report_a,
            &report_b,
            self.diff_trace_a_path.as_ref().and_then(|p| p.to_str()),
            self.diff_trace_b_path.as_ref().and_then(|p| p.to_str()),
        ));
    }

    fn start_rca_load(&mut self, which: &str) {
        let path = match which {
            "main" => self.rca_trace_path.clone(),
            "compared" => self.rca_compared_path.clone(),
            _ => None,
        };
        let Some(path) = path else { return };

        self.rca_loading = true;
        self.rca_error = None;
        let (tx, rx) = mpsc::channel();
        let which = which.to_string();
        std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                trace_core::analyze_file(&path)
            }));
            let result = match result {
                Ok(Ok(analysis)) => RcaLoadResult::Ok(which, Box::new(analysis)),
                Ok(Err(e)) => RcaLoadResult::Err(format!("{}: {e}", path.display())),
                Err(panic) => {
                    let msg = if let Some(s) = panic.downcast_ref::<&str>() {
                        format!("analysis panicked: {s}")
                    } else if let Some(s) = panic.downcast_ref::<String>() {
                        format!("analysis panicked: {s}")
                    } else {
                        "analysis panicked with unknown error".to_string()
                    };
                    RcaLoadResult::Err(format!("{}: {msg}", path.display()))
                }
            };
            let _ = tx.send(result);
        });
        self.rca_load_rx = Some(rx);
    }

    fn poll_rca_load(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.rca_load_rx.take() else { return };
        match rx.try_recv() {
            Ok(RcaLoadResult::Ok(which, analysis)) => {
                match which.as_str() {
                    "main" => self.rca_analysis = Some(analysis),
                    "compared" => self.rca_analysis_compared = Some(analysis),
                    _ => {}
                }
                self.rca_loading = false;
                self.reanalyze_rca();
            }
            Ok(RcaLoadResult::Err(msg)) => {
                self.rca_loading = false;
                self.rca_error = Some(msg);
            }
            Err(mpsc::TryRecvError::Empty) => {
                self.rca_load_rx = Some(rx);
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.rca_loading = false;
                self.rca_error = Some("rca loader thread died unexpectedly".into());
            }
        }
    }

    fn reanalyze_rca(&mut self) {
        if self.rca_analysis.is_none() {
            return;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let config = AnalysisConfig {
                p2_star_unit_ms: self.p2_star_unit,
                ..Default::default()
            };
            let report = trace_core::analysis::analyze(
                self.rca_analysis.as_ref().unwrap(),
                self.rca_db.as_ref(),
                &config,
            );

            let diff_report = if let Some(comp_analysis) = &self.rca_analysis_compared {
                let comp_report = trace_core::analysis::analyze(
                    comp_analysis,
                    self.rca_db_compared.as_ref(),
                    &config,
                );
                Some(trace_core::analysis::compare_reports(
                    &report,
                    &comp_report,
                    self.rca_trace_path.as_ref().and_then(|p| p.to_str()),
                    self.rca_compared_path.as_ref().and_then(|p| p.to_str()),
                ))
            } else {
                None
            };

            trace_core::analysis::generate_rca_report(
                &report,
                diff_report.as_ref(),
                self.rca_trace_path.as_ref().and_then(|p| p.to_str()),
                self.rca_compared_path.as_ref().and_then(|p| p.to_str()),
            )
        }));
        match result {
            Ok(rca_report) => {
                self.rca_report = Some(rca_report);
                self.rca_error = None;
            }
            Err(panic) => {
                let msg = if let Some(s) = panic.downcast_ref::<&str>() {
                    s.to_string()
                } else if let Some(s) = panic.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unknown panic".to_string()
                };
                self.rca_error = Some(format!("RCA analysis failed: {msg}"));
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        ctx.set_visuals(egui::Visuals::dark());
        self.poll_load(&ctx);

        // ---- top bar -----------------------------------------------------
        egui::Panel::top("top").show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui.button("Open Trace…").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter(
                            "Trace files (txt, log, asc, csv)",
                            &["txt", "log", "asc", "csv"],
                        )
                        .add_filter("All files", &["*"])
                        .pick_file()
                    {
                        self.trace_path = Some(path);
                        self.start_load();
                    }
                }
                if ui.button("Load DB…").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("JSON database", &["json"])
                        .pick_file()
                    {
                        match std::fs::read_to_string(&path)
                            .map_err(|e| format!("cannot read: {e}"))
                            .and_then(|s| TraceDb::from_json_str(&s).map_err(|e| e.to_string()))
                        {
                            Ok(db) => {
                                self.db = Some(db);
                                self.db_path = Some(path);
                                self.error = None;
                                self.reanalyze();
                            }
                            Err(e) => self.error = Some(format!("{}: {e}", path.display())),
                        }
                    }
                }
                ui.separator();
                ui.label("P2* unit:");
                egui::ComboBox::from_id_salt("p2_unit")
                    .selected_text(match self.p2_star_unit {
                        None => "auto".to_string(),
                        Some(1) => "1 ms".to_string(),
                        Some(100) => "100 ms".to_string(),
                        Some(n) => format!("{n} ms"),
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.p2_star_unit, None, "auto");
                        ui.selectable_value(&mut self.p2_star_unit, Some(1), "1 ms");
                        ui.selectable_value(&mut self.p2_star_unit, Some(100), "100 ms");
                    });
                ui.separator();
                if self.loading {
                    ui.add(egui::Spinner::new());
                    ui.label("loading trace…");
                } else if let Some(path) = &self.trace_path {
                    ui.label(
                        path.file_name()
                            .map(|n| n.to_string_lossy())
                            .unwrap_or_default(),
                    );
                    if let Some(report) = &self.report {
                        if report.summary.exchanges > 0 {
                            ui.label(format!(
                                "  ·  {} frames · {} exchanges · {}",
                                report.summary.frames,
                                report.summary.exchanges,
                                trace_core::format_duration_us(report.summary.duration_us)
                            ));
                        } else {
                            ui.label(format!(
                                "  ·  {} frames · {} CAN IDs · {}",
                                report.summary.frames,
                                report.summary.distinct_can_ids,
                                trace_core::format_duration_us(report.summary.duration_us)
                            ));
                        }
                        if let Some(name) = self.db.as_ref().and_then(|d| d.module_name.as_ref()) {
                            ui.label(format!("  ·  module {name}"));
                        }
                    }
                } else {
                    ui.label("no trace loaded");
                }
            });
            if let Some(err) = &self.error {
                ui.colored_label(egui::Color32::LIGHT_RED, err);
            }
        });

        // ---- tabs -----------------------------------------------------------
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Overview, "Overview");
                ui.selectable_value(&mut self.tab, Tab::Messages, "Messages");
                ui.selectable_value(&mut self.tab, Tab::Sessions, "Sessions & Flows");
                ui.selectable_value(&mut self.tab, Tab::DidsDtc, "DIDs & DTCs");
                ui.selectable_value(&mut self.tab, Tab::DidHistory, "DID Timeline");
                ui.selectable_value(&mut self.tab, Tab::CanTraffic, "CAN Traffic");
                ui.selectable_value(&mut self.tab, Tab::Anomalies, "Anomalies");
                ui.selectable_value(&mut self.tab, Tab::Diff, "Compare");
                ui.selectable_value(&mut self.tab, Tab::Rca, "Root Cause");
            });
        });

        // ---- empty state (only for non-Diff/Rca tabs) ---------------------------------------------------
        let Some(report) = self.report.take() else {
            // On Diff/Rca tab, show the UI even without main trace
            if self.tab == Tab::Diff {
                egui::CentralPanel::default().show(ui, |ui| {
                    diff_view::show(self, ui);
                });
            } else if self.tab == Tab::Rca {
                egui::CentralPanel::default().show(ui, |ui| {
                    rca_view::show(self, ui);
                });
            } else {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.centered_and_justified(|ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(80.0);
                            ui.heading("UDS Trace Analyzer");
                            ui.add_space(12.0);
                            ui.label("Open a CAN/UDS diagnostic trace file to begin.");
                            ui.label(
                                "Supports Accelera/tool text, Vector ASC, candump, CSV/TSV and generic text traces. \
                                 UDS/ISO-TP and generic CAN/J1939 traffic are analyzed.",
                            );
                        });
                    });
                });
            }
            // poll diff/rca loading before returning
            self.poll_diff_load(&ctx);
            self.poll_rca_load(&ctx);
            return;
        };

        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Overview => views::overview(ui, &report),
            Tab::Messages => views::messages(self, ui, &report),
            Tab::Sessions => views::sessions(ui, &report),
            Tab::DidsDtc => views::dids_dtc(ui, &report),
            Tab::DidHistory => did_view::show(self, ui, &report),
            Tab::CanTraffic => can_view::show(self, ui, &report),
            Tab::Anomalies => views::anomalies(ui, &report),
            Tab::Diff => diff_view::show(self, ui),
            Tab::Rca => rca_view::show(self, ui),
        });
        self.report = Some(report);
        // poll diff/rca loading
        self.poll_diff_load(&ctx);
        self.poll_rca_load(&ctx);
    }
}

fn main() -> eframe::Result {
    // Install panic hook to log panics instead of silently crashing
    std::panic::set_hook(Box::new(|info| {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "unknown panic".to_string()
        };
        let location = info.location().map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column())).unwrap_or_else(|| "unknown location".to_string());
        eprintln!("PANIC at {location}: {msg}");
    }));

    // Optional: uds-analyzer [trace-file] [db-file.json]
    let args: Vec<String> = std::env::args().skip(1).collect();
    let initial_trace = args.first().map(PathBuf::from).filter(|p| p.is_file());
    let initial_db = args.get(1).map(PathBuf::from).filter(|p| p.is_file());

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1440.0, 900.0])
            .with_min_inner_size([900.0, 600.0])
            .with_title("UDS Trace Analyzer"),
        ..Default::default()
    };
    eframe::run_native(
        "UDS Trace Analyzer",
        options,
        Box::new(move |_cc| {
            let mut app = App::default();
            if let Some(path) = initial_db {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if let Ok(db) = TraceDb::from_json_str(&text) {
                        app.db_path = Some(path);
                        app.db = Some(db);
                    }
                }
            }
            if let Some(path) = initial_trace {
                app.trace_path = Some(path);
                app.start_load();
            }
            Ok(Box::new(app))
        }),
    )
}
