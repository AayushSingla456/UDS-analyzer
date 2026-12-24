mod render;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use trace_core::{analyze_file, AnalysisConfig, TraceDb, analysis::{compare_reports, generate_rca_report}};

#[derive(Parser)]
#[command(
    name = "uds-cli",
    about = "Analyze a CAN/UDS diagnostic trace: sessions, security access, \
             firmware downloads, timing and anomalies",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Analyze a single trace file
    Analyze {
        /// Path to the trace file
        trace: PathBuf,
        /// JSON trace database profile (DID/DTC/routine names)
        #[arg(short, long, value_name = "FILE")]
        db: Option<PathBuf>,
        /// Write the full JSON report to FILE (in addition to the text summary)
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Print the full JSON report to stdout instead of the text summary
        #[arg(long)]
        json: bool,
        /// Override the P2* unit multiplier (1 = milliseconds, 100 = 100 ms units)
        #[arg(long, value_name = "MS")]
        p2_star_unit: Option<u32>,
        /// List every request/response exchange
        #[arg(short, long)]
        verbose: bool,
        /// Print every DID read with request/response CAN IDs and frame evidence
        #[arg(long)]
        did_history: bool,
    },
    /// Compare two trace files (diff)
    Diff {
        /// First trace file (baseline/good)
        trace_a: PathBuf,
        /// Second trace file (test/bad)
        trace_b: PathBuf,
        /// JSON trace database profile for trace A
        #[arg(long, value_name = "FILE")]
        db_a: Option<PathBuf>,
        /// JSON trace database profile for trace B
        #[arg(long, value_name = "FILE")]
        db_b: Option<PathBuf>,
        /// Write the diff JSON report to FILE
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Print the full JSON diff report to stdout
        #[arg(long)]
        json: bool,
        /// Override the P2* unit multiplier (1 = milliseconds, 100 = 100 ms units)
        #[arg(long, value_name = "MS")]
        p2_star_unit: Option<u32>,
    },
    /// Root Cause Analysis on a trace file
    Rca {
        /// Path to the trace file
        trace: PathBuf,
        /// Optional second trace file for comparative RCA
        #[arg(long, value_name = "FILE")]
        compared: Option<PathBuf>,
        /// JSON trace database profile
        #[arg(short, long, value_name = "FILE")]
        db: Option<PathBuf>,
        /// Database for compared trace (if --compared is used)
        #[arg(long, value_name = "FILE")]
        db_compared: Option<PathBuf>,
        /// Write the RCA JSON report to FILE
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Print the full JSON RCA report to stdout
        #[arg(long)]
        json: bool,
        /// Override the P2* unit multiplier (1 = milliseconds, 100 = 100 ms units)
        #[arg(long, value_name = "MS")]
        p2_star_unit: Option<u32>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Analyze { trace, db, output, json, p2_star_unit, verbose, did_history } => {
            run_analyze(&trace, db, output, json, p2_star_unit, verbose, did_history)
        }
        Commands::Diff { trace_a, trace_b, db_a, db_b, output, json, p2_star_unit } => {
            run_diff(&trace_a, &trace_b, db_a, db_b, output, json, p2_star_unit)
        }
        Commands::Rca { trace, compared, db, db_compared, output, json, p2_star_unit } => {
            run_rca(&trace, compared.as_ref(), db, db_compared.as_ref(), output, json, p2_star_unit)
        }
    }
}

fn run_analyze(
    trace: &PathBuf,
    db: Option<PathBuf>,
    output: Option<PathBuf>,
    json: bool,
    p2_star_unit: Option<u32>,
    verbose: bool,
    did_history: bool,
) -> ExitCode {
    let db = match &db {
        Some(path) => {
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: cannot read database {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            };
            match TraceDb::from_json_str(&text) {
                Ok(db) => Some(db),
                Err(e) => {
                    eprintln!("error: invalid database {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            }
        }
        None => None,
    };

    let analysis = match analyze_file(trace) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let config = AnalysisConfig {
        p2_star_unit_ms: p2_star_unit,
        ..Default::default()
    };
    let report = trace_core::analysis::analyze(&analysis, db.as_ref(), &config);

    if json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        print!("{}", render::summary(&report, db.as_ref()));
        println!(
            "Frames classified: {} diagnostic, {} other CAN (retained, not UDS decoded)",
            report.summary.diagnostic_frames, report.summary.other_can_frames
        );
        if did_history {
            for r in &report.did_history {
                println!(
                    "#{} {} {} — {}",
                    r.order,
                    r.dids.join(", "),
                    r.names.join(", "),
                    r.result
                );
                for (label, evidence) in [("REQ", r.request.as_ref()), ("RSP", r.response.as_ref())] {
                    if let Some(m) = evidence {
                        println!(
                            "  {label} {} {} channel {:?} frames {:?}: {}",
                            trace_core::format_timestamp_us(m.timestamp_us),
                            m.can_id,
                            m.channel,
                            m.frame_counters,
                            m.payload_hex
                        );
                    }
                }
                println!(
                    "  response order {:?}; elapsed {:?} µs; {}",
                    r.response_order,
                    r.elapsed_us,
                    r.interpretation
                        .as_deref()
                        .or(r.value_hex.as_deref())
                        .unwrap_or("")
                );
            }
        }
        if verbose {
            print!("\n{}", render::exchanges(&analysis));
        }
    }

    if let Some(out) = &output {
        let json = serde_json::to_string_pretty(&report).unwrap();
        if let Err(e) = std::fs::write(out, json) {
            eprintln!("error: failed to write output: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("JSON report written to {}", out.display());
    }
    ExitCode::SUCCESS
}

fn run_diff(
    trace_a: &PathBuf,
    trace_b: &PathBuf,
    db_a: Option<PathBuf>,
    db_b: Option<PathBuf>,
    output: Option<PathBuf>,
    json: bool,
    p2_star_unit: Option<u32>,
) -> ExitCode {
    let db_a = match &db_a {
        Some(path) => {
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: cannot read database {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            };
            match TraceDb::from_json_str(&text) {
                Ok(db) => Some(db),
                Err(e) => {
                    eprintln!("error: invalid database {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            }
        }
        None => None,
    };

    let db_b = match &db_b {
        Some(path) => {
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: cannot read database {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            };
            match TraceDb::from_json_str(&text) {
                Ok(db) => Some(db),
                Err(e) => {
                    eprintln!("error: invalid database {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            }
        }
        None => None,
    };

    let analysis_a = match analyze_file(trace_a) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: failed to analyze trace A: {e}");
            return ExitCode::FAILURE;
        }
    };

    let analysis_b = match analyze_file(trace_b) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: failed to analyze trace B: {e}");
            return ExitCode::FAILURE;
        }
    };

    let config = AnalysisConfig {
        p2_star_unit_ms: p2_star_unit,
        ..Default::default()
    };

    let report_a = trace_core::analysis::analyze(&analysis_a, db_a.as_ref(), &config);
    let report_b = trace_core::analysis::analyze(&analysis_b, db_b.as_ref(), &config);

    let diff_report = compare_reports(
        &report_a,
        &report_b,
        Some(trace_a.to_str().unwrap_or("trace_a")),
        Some(trace_b.to_str().unwrap_or("trace_b")),
    );

    if json {
        println!("{}", serde_json::to_string_pretty(&diff_report).unwrap());
    } else {
        print_diff_text(&diff_report);
    }

    if let Some(out) = &output {
        let json = serde_json::to_string_pretty(&diff_report).unwrap();
        if let Err(e) = std::fs::write(out, json) {
            eprintln!("error: failed to write output: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("JSON diff report written to {}", out.display());
    }

    if diff_report.summary.identical {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_rca(
    trace: &PathBuf,
    compared: Option<&PathBuf>,
    db: Option<PathBuf>,
    db_compared: Option<&PathBuf>,
    output: Option<PathBuf>,
    json: bool,
    p2_star_unit: Option<u32>,
) -> ExitCode {
    let db = match &db {
        Some(path) => {
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: cannot read database {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            };
            match TraceDb::from_json_str(&text) {
                Ok(db) => Some(db),
                Err(e) => {
                    eprintln!("error: invalid database {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            }
        }
        None => None,
    };

    let compared_db = match db_compared {
        Some(path) => {
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: cannot read database {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            };
            match TraceDb::from_json_str(&text) {
                Ok(db) => Some(db),
                Err(e) => {
                    eprintln!("error: invalid database {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            }
        }
        None => None,
    };

    let analysis = match analyze_file(trace) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: failed to analyze trace: {e}");
            return ExitCode::FAILURE;
        }
    };

    let config = AnalysisConfig {
        p2_star_unit_ms: p2_star_unit,
        ..Default::default()
    };

    let report = trace_core::analysis::analyze(&analysis, db.as_ref(), &config);

    let diff_report = if let Some(compared_path) = compared {
        let comp_analysis = match analyze_file(compared_path) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("error: failed to analyze compared trace: {e}");
                return ExitCode::FAILURE;
            }
        };
        let comp_report = trace_core::analysis::analyze(&comp_analysis, compared_db.as_ref(), &config);
        Some(compare_reports(
            &report,
            &comp_report,
            Some(trace.to_str().unwrap_or("trace")),
            Some(compared_path.to_str().unwrap_or("compared")),
        ))
    } else {
        None
    };

    let rca_report = generate_rca_report(
        &report,
        diff_report.as_ref(),
        Some(trace.to_str().unwrap_or("trace")),
        compared.map(|p| p.to_str().unwrap_or("compared")),
    );

    if json {
        println!("{}", serde_json::to_string_pretty(&rca_report).unwrap());
    } else {
        print_rca_text(&rca_report);
    }

    if let Some(out) = &output {
        let json = serde_json::to_string_pretty(&rca_report).unwrap();
        if let Err(e) = std::fs::write(out, json) {
            eprintln!("error: failed to write output: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("JSON RCA report written to {}", out.display());
    }

    if rca_report.summary.critical_root_causes > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn print_rca_text(report: &trace_core::analysis::RcaReport) {
    println!("UDS Root Cause Analysis Report");
    println!("==============================");
    println!();
    println!("Trace: {}", report.trace_path.as_deref().unwrap_or("?"));
    if let Some(compared) = &report.compared_trace_path {
        println!("Compared: {}", compared);
    }
    println!("Generated: {}", report.generated_at);
    println!();

    // Summary
    println!("Summary");
    println!("-------");
    println!("  Total evidence: {}", report.summary.total_evidence);
    println!("  Root causes: {}", report.summary.total_root_causes);
    println!("  Causal chains: {}", report.summary.total_causal_chains);
    println!("  Critical root causes: {}", report.summary.critical_root_causes);
    if let Some(top) = &report.summary.top_root_cause {
        println!("  Top root cause: {top}");
    }
    println!();

    // Root Causes
    if !report.root_causes.is_empty() {
        println!("Root Causes");
        println!("-----------");
        for (i, rc) in report.root_causes.iter().enumerate() {
            let sev_label = if rc.confidence >= 0.7 { "CRITICAL" } else if rc.confidence >= 0.5 { "HIGH" } else { "MEDIUM" };
            println!("  {}. [{}] {} (confidence: {:.0}%)", i + 1, sev_label, rc.title, rc.confidence * 100.0);
            println!("     Type: {:?}", rc.r#type);
            println!("     {}", rc.description);
            if let Some(ts) = rc.timestamp_us {
                println!("     Time: {}", trace_core::format_timestamp_us(ts));
            }
            if let Some(did) = rc.did {
                println!("     DID: 0x{:04X}", did);
            }
            if let Some(svc) = &rc.service {
                println!("     Service: {svc}");
            }
            if let Some(fix) = &rc.suggested_fix {
                println!("     Suggested fix: {fix}");
            }
            if !rc.chains.is_empty() {
                println!("     Causal chains: {}", rc.chains.join(", "));
            }
            println!();
        }
    }

    // Causal Chains
    if !report.causal_chains.is_empty() {
        println!("Causal Chains");
        println!("-------------");
        for cc in &report.causal_chains {
            println!("  Chain {}: {} (confidence: {:.0}%)", cc.id, cc.description, cc.total_confidence * 100.0);
            for link in &cc.links {
                println!("    {} --[{:?}]--> {}", link.from_id, link.link_type, link.to_id);
                println!("        {}", link.description);
            }
            println!();
        }
    }

    // Evidence
    if !report.evidence.is_empty() {
        println!("Evidence Details");
        println!("----------------");
        for e in &report.evidence {
            let ts = e.timestamp_us.map(|t| trace_core::format_timestamp_us(t)).unwrap_or_else(|| "-".to_string());
            println!("  {} [{:?}] {} (confidence: {:.0}%)", e.id, e.r#type, e.description, e.confidence * 100.0);
            println!("     Time: {ts}");
            if let Some(did) = e.did {
                println!("     DID: 0x{:04X}", did);
            }
            if let Some(svc) = &e.service {
                println!("     Service: {svc}");
            }
            println!();
        }
    }
}

fn print_diff_text(report: &trace_core::analysis::DiffReport) {
    println!("UDS Trace Diff Report");
    println!("=====================");
    println!();
    println!("Trace A: {} ({} frames, {} UDS msgs, {} exchanges)",
        report.summary.trace_a_path.as_deref().unwrap_or("?"),
        report.trace_a_summary.frames,
        report.trace_a_summary.uds_messages,
        report.trace_a_summary.exchanges
    );
    println!("Trace B: {} ({} frames, {} UDS msgs, {} exchanges)",
        report.summary.trace_b_path.as_deref().unwrap_or("?"),
        report.trace_b_summary.frames,
        report.trace_b_summary.uds_messages,
        report.trace_b_summary.exchanges
    );
    println!();

    println!("Summary");
    println!("-------");
    println!("  Identical: {}", if report.summary.identical { "YES" } else { "NO" });
    println!("  Total differences: {}", report.summary.total_differences);
    println!("  Critical differences: {}", report.summary.critical_differences);
    println!();

    // Frame diff
    println!("Frame Diff");
    println!("----------");
    println!("  Trace A frames: {}", report.frame_diff.total_a);
    println!("  Trace B frames: {}", report.frame_diff.total_b);
    println!("  Common: {}", report.frame_diff.common);
    println!("  Only in A: {}", report.frame_diff.a_only);
    println!("  Only in B: {}", report.frame_diff.b_only);
    if !report.frame_diff.payload_mismatches.is_empty() {
        println!("  Payload mismatches: {}", report.frame_diff.payload_mismatches.len());
    }
    println!();

    // DID diff
    println!("DID Diff");
    println!("--------");
    println!("  Trace A DID reads: {}", report.did_diff.total_reads_a);
    println!("  Trace B DID reads: {}", report.did_diff.total_reads_b);
    println!("  Common DIDs: {}", report.did_diff.common_dids.len());
    println!("  DIDs only in A: {}", report.did_diff.dids_only_in_a.len());
    println!("  DIDs only in B: {}", report.did_diff.dids_only_in_b.len());
    println!("  Value mismatches: {}", report.did_diff.value_mismatches.len());
    println!("  Timing mismatches: {}", report.did_diff.timing_mismatches.len());
    
    if !report.did_diff.dids_only_in_a.is_empty() {
        println!("  Only in A: {:?}", report.did_diff.dids_only_in_a);
    }
    if !report.did_diff.dids_only_in_b.is_empty() {
        println!("  Only in B: {:?}", report.did_diff.dids_only_in_b);
    }
    if !report.did_diff.value_mismatches.is_empty() {
        println!("  Value mismatches:");
        for m in &report.did_diff.value_mismatches {
            println!("    DID 0x{:04X} (occ {}): A={:?} vs B={:?}", 
                m.did, m.occurrence_index, m.value_a, m.value_b);
        }
    }
    println!();

    // Timing diff
    println!("Timing Diff");
    println!("-----------");
    println!("  P2 violations: A={} B={}", report.timing_diff.p2_violations_a, report.timing_diff.p2_violations_b);
    println!("  P2* violations: A={} B={}", report.timing_diff.p2_star_violations_a, report.timing_diff.p2_star_violations_b);
    println!("  Implausibly fast: A={} B={}", report.timing_diff.implausibly_fast_a, report.timing_diff.implausibly_fast_b);
    if !report.timing_diff.slowest_exchanges_diff.is_empty() {
        println!("  Slow exchange timing differences:");
        for d in &report.timing_diff.slowest_exchanges_diff {
            println!("    {}: ΔA={:?} ΔB={:?} diff={}µs",
                d.service, d.delta_a, d.delta_b, d.delta_diff_us);
        }
    }
    println!();

    // Anomaly diff
    println!("Anomaly Diff");
    println!("------------");
    println!("  Trace A anomalies: {}", report.anomaly_diff.total_a);
    println!("  Trace B anomalies: {}", report.anomaly_diff.total_b);
    println!("  Common kinds: {}", report.anomaly_diff.common_kinds.len());
    println!("  Only in A: {}", report.anomaly_diff.only_in_a.len());
    println!("  Only in B: {}", report.anomaly_diff.only_in_b.len());
    println!("  Severity changes: {}", report.anomaly_diff.severity_changes.len());
    
    if !report.anomaly_diff.only_in_a.is_empty() {
        println!("  Only in A: {:?}", report.anomaly_diff.only_in_a);
    }
    if !report.anomaly_diff.only_in_b.is_empty() {
        println!("  Only in B: {:?}", report.anomaly_diff.only_in_b);
    }
    if !report.anomaly_diff.severity_changes.is_empty() {
        println!("  Severity changes:");
        for c in &report.anomaly_diff.severity_changes {
            println!("    {}: {:?} -> {:?}", c.kind, c.severity_a, c.severity_b);
        }
    }
    println!();

    // Divergences
    if let Some(first) = &report.first_divergence {
        println!("First Divergence");
        println!("----------------");
        println!("  Kind: {:?}", first.kind);
        println!("  Description: {}", first.description);
        if let Some(ts) = first.timestamp_a {
            println!("  Time A: {}", trace_core::format_timestamp_us(ts));
        }
        if let Some(ts) = first.timestamp_b {
            println!("  Time B: {}", trace_core::format_timestamp_us(ts));
        }
        println!();
    }

    if !report.all_divergences.is_empty() {
        println!("All Divergences ({})", report.all_divergences.len());
        println!("-------------------");
        for (i, d) in report.all_divergences.iter().enumerate() {
            println!("  {}. {:?}: {}", i + 1, d.kind, d.description);
        }
        println!();
    }

    // Cross-ECU links
    if !report.cross_ecu_links.is_empty() {
        println!("Cross-ECU Correlations ({})", report.cross_ecu_links.len());
        println!("-----------------------");
        for link in &report.cross_ecu_links {
            println!("  {} <-> {}: {} ({:?}, confidence={:.0}%)",
                link.ecu_a, link.ecu_b, link.description, link.correlation_type, link.confidence * 100.0);
        }
        println!();
    }

    println!("Compared at: {}", report.summary.compared_at);
}