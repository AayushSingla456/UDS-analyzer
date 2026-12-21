use clap::Parser;

#[derive(Parser)]
#[command(name = "uds-cli", about = "UDS trace analyzer (skeleton — full implementation lands in phase 1/5)")]
struct Cli {
    /// Path to a trace file
    trace: std::path::PathBuf,
}

fn main() {
    let cli = Cli::parse();
    println!("UDS CLI skeleton — trace: {}", cli.trace.display());
}