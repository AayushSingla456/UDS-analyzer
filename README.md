# UDS Trace Analyzer

Desktop analyzer for UDS (ISO 14229) traces captured from automotive diagnostic tools.

Parses raw CAN traces, reassembles ISO-TP (ISO 15765-2) segments, decodes every UDS
service, negative response, DID, DTC and timing parameter, and presents the full
picture: session flow, security access, firmware download sessions, response timing
and anomalies.

## Crates

| Crate | Purpose |
|---|---|
| `trace-core` | Pure library: trace parsing, ISO-TP reassembly, UDS decoding, analysis engine, JSON DB profiles |
| `uds-analyzer-gui` | egui/eframe desktop app (`uds-analyzer`) |
| `uds-analyzer-cli` | Command-line analyzer / report generator (`uds-cli`) |

## Build

```sh
cargo build --workspace
```

## Usage (CLI)

```sh
cargo run -p uds-analyzer-cli -- path\to\trace.txt
```

## Sample data

Drop trace files into `samples/` (gitignored) for local testing; integration tests
pick them up automatically when present.