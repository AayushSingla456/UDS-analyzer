#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod can_view;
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
            });
        });

        // ---- empty state ---------------------------------------------------
        let Some(report) = self.report.take() else {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.centered_and_justified(|ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(80.0);
                        ui.heading("UDS Trace Analyzer");
                        ui.add_space(12.0);
                        ui.label("Open a CAN/UDS diagnostic trace file to begin.");
                        ui.label(
                            "Supports diagnostic-tool text, Vector ASC, candump, CSV/TSV and generic text traces. \
                             UDS/ISO-TP and generic CAN/J1939 traffic are analyzed.",
                        );
                    });
                });
            });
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
        });
        self.report = Some(report);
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
