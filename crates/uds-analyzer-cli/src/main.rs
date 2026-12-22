mod render;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use trace_core::{analyze_file, AnalysisConfig, TraceDb};

#[derive(Parser)]
#[command(
    name = "uds-cli",
    about = "Analyze a CAN/UDS diagnostic trace: sessions, security access, \
             firmware downloads, timing and anomalies",
    version
)]
struct Cli {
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
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let db = match &cli.db {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read database {}: {e}", path.display()))?;
            Some(
                TraceDb::from_json_str(&text)
                    .map_err(|e| format!("invalid database {}: {e}", path.display()))?,
            )
        }
        None => None,
    };

    let analysis = analyze_file(&cli.trace)?;
    let config = AnalysisConfig {
        p2_star_unit_ms: cli.p2_star_unit,
        ..Default::default()
    };
    let report = trace_core::analysis::analyze(&analysis, db.as_ref(), &config);

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render::summary(&report, db.as_ref()));
        println!(
            "Frames classified: {} diagnostic, {} other CAN (retained, not UDS decoded)",
            report.summary.diagnostic_frames, report.summary.other_can_frames
        );
        if cli.did_history {
            for r in &report.did_history {
                println!(
                    "#{} {} {} — {}",
                    r.order,
                    r.dids.join(", "),
                    r.names.join(", "),
                    r.result
                );
                for (label, evidence) in [("REQ", r.request.as_ref()), ("RSP", r.response.as_ref())]
                {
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
        if cli.verbose {
            print!("\n{}", render::exchanges(&analysis));
        }
    }

    if let Some(out) = &cli.output {
        let json = serde_json::to_string_pretty(&report)?;
        std::fs::write(out, json)?;
        eprintln!("JSON report written to {}", out.display());
    }
    Ok(())
}
