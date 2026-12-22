//! trace-core: parsing, ISO-TP reassembly, UDS decoding and analysis for
//! CAN/UDS diagnostic traces captured from automotive diagnostic tools.

pub mod analysis;
pub mod db;
pub mod isotp;
pub mod j1939;
pub mod model;
pub mod parser;
pub mod uds;

pub use analysis::{analyze, AnalysisConfig, AnalysisReport};
pub use db::TraceDb;
pub use isotp::{reassemble, IsoTpMessage, Reassembled};
pub use model::{format_duration_us, format_timestamp_us, CanFrame};
pub use parser::{parse_file, ParseError, ParsedTrace};
pub use uds::addressing::DiagnosticSelection;
pub use uds::{
    build_exchanges, build_exchanges_with, classify, endpoints, Endpoints, Exchange, MessageKind,
    UdsMessage,
};

use std::path::Path;

/// The result of running the full analysis pipeline over a trace file:
/// parse -> diagnostic-ID selection -> ISO-TP reassembly -> UDS decoding ->
/// request/response pairing.
#[derive(Debug)]
pub struct TraceAnalysis {
    pub parsed: ParsedTrace,
    /// CAN identifiers selected as UDS endpoints for this trace.
    pub diagnostic: DiagnosticSelection,
    pub reassembled: Reassembled,
    pub messages: Vec<UdsMessage>,
    pub exchanges: Vec<Exchange>,
    pub endpoints: Endpoints,
}

/// Parses, reassembles, decodes and pairs a trace file in one call.
pub fn analyze_file(path: &Path) -> Result<TraceAnalysis, ParseError> {
    let parsed = parse_file(path)?;
    let diagnostic = uds::addressing::detect(&parsed.frames);
    let reassembled =
        isotp::reassemble_iter(parsed.frames.iter().filter(|f| diagnostic.includes(f.id)));
    let messages = classify(&reassembled.messages);
    let exchanges = build_exchanges_with(&messages, &|a, b| diagnostic.is_peer(a, b));
    let endpoints = endpoints(&messages);
    Ok(TraceAnalysis {
        parsed,
        diagnostic,
        reassembled,
        messages,
        exchanges,
        endpoints,
    })
}
