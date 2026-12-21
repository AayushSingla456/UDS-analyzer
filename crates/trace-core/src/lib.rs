//! trace-core: parsing, ISO-TP reassembly, UDS decoding and analysis for
//! CAN/UDS diagnostic traces captured from automotive diagnostic tools.

pub mod analysis;
pub mod db;
pub mod isotp;
pub mod model;
pub mod parser;
pub mod uds;

pub use analysis::{analyze, AnalysisConfig, AnalysisReport};
pub use db::TraceDb;
pub use isotp::{reassemble, IsoTpMessage, Reassembled};
pub use model::{format_duration_us, format_timestamp_us, CanFrame};
pub use parser::{parse_file, ParseError, ParsedTrace};
pub use uds::{
    build_exchanges, classify, endpoints, Endpoints, Exchange, MessageKind, UdsMessage,
};

use std::path::Path;

/// The result of running the full analysis pipeline over a trace file:
/// parse -> ISO-TP reassembly -> UDS decoding -> request/response pairing.
#[derive(Debug)]
pub struct TraceAnalysis {
    pub parsed: ParsedTrace,
    pub reassembled: Reassembled,
    pub messages: Vec<UdsMessage>,
    pub exchanges: Vec<Exchange>,
    pub endpoints: Endpoints,
}

/// Parses, reassembles, decodes and pairs a trace file in one call.
pub fn analyze_file(path: &Path) -> Result<TraceAnalysis, ParseError> {
    let parsed = parse_file(path)?;
    let reassembled = reassemble(&parsed.frames);
    let messages = classify(&reassembled.messages);
    let exchanges = build_exchanges(&messages);
    let endpoints = endpoints(&messages);
    Ok(TraceAnalysis {
        parsed,
        reassembled,
        messages,
        exchanges,
        endpoints,
    })
}