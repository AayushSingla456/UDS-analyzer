# UDS Trace Analyzer

A desktop analysis suite for **CAN / ISO 15765 (UDS)** diagnostic traces, written in Rust.
Open a trace captured from any automotive diagnostic tool — or a plain log from a
CAN interface — and get a structured picture of what the ECU actually did:
sessions, security access, DID reads, firmware downloads, timing behaviour and
anomalies.

Two front-ends ship in one workspace:

| Binary | Front-end |
|---|---|
| `uds-analyzer` | Interactive GUI (egui / eframe) |
| `uds-cli` | Command-line reporter (scriptable, CI-friendly) |

Both run on the same analysis core (`trace-core`), so every number in the GUI
is reproducible from the command line.

---

## Features

### Trace formats

The parser auto-detects the format of the input file — no flags required:

- **Diagnostic-tool text exports** — including *mixed-layout* files that carry
  UDS on 11-bit CAN IDs on one channel and J1939 on 29-bit IDs on another, in
  the same file (layout is detected per frame)
- **Vector ASC** (`.asc`)
- **candump** (SocketCAN `.log`)
- **CSV / TSV** with a header (`time, can_id, data, …`) — column names are
  matched flexibly, timestamps may be in s / ms / µs / ns
- **Generic text lines** — `timestamp id data-bytes`, with optional channel,
  direction and length metadata

Binary trace containers are detected and reported clearly rather than mis-parsed.

### UDS / ISO-TP analysis

- Automatic **endpoint detection** for UDS client ↔ server addresses (standard
  `18DAxxxx`/`7E0–7EF` addressing as well as proprietary ID correlations)
- **ISO-TP reassembly**: single & multi-frame messages, flow-control tracking,
  reassembly-issue reporting
- **Service-level decoding** of request/response exchanges:
  - Diagnostic session control (P2 / P2\* reporting)
  - ECU reset
  - DTC read & clear
  - Data by identifier (read/write)
  - Security access (seed/key outcome per level)
  - Routine control
  - Firmware **downloads**: `RequestDownload` → `TransferData` → `RequestTransferExit`
    with per-session address, size, block count and transfer rate
  - Tester present
- **Negative-response (NRC) breakdown** with the standard ISO 14229-1 names

### DID / DTC history

- Per-DID read history: value, occurrence count, negative responses, and
  request/response evidence frames
- Stored **UDS DTCs** and **J1939 DM1/DM2 fault codes** extracted from PGNs
- Repeated reads are kept in arrival order; ambiguous multi-DID responses are
  never guessed — a DID database (below) is used when provided

### J1939 / CAN traffic

- 29-bit ID decoding: **PGN extraction**, source/destination addresses,
  broadcast detection
- Known-PGN signal tables (EEC1/EEC2/EEC3, EBC1/EBC2, CCVS1/CCVS2, …)
- Per-ID statistics: frame counts, last-seen timestamps, UDS vs. J1939 vs.
  plain CAN classification

### Anomaly detection

Each run produces a severity-tagged (error / warning / info) anomaly list with
reasoning and evidence frames, including:

- missing responses to requests
- **P2\* timing violations** against the ECU-announced P2\* value
- implausibly fast responses (replay / simulated-trace indicator)
- security-access anomalies (failed seed/key exchanges)
- session anomalies and transfer-counter jumps
- download and gateway-routing anomalies

The P2\* unit can be auto-detected or pinned (1 ms / 100 ms) to match the ECU.

### DID / trace database (optional)

Both front-ends accept an optional JSON database (`-d, --db`) that maps
DIDs, DTCs and J1939 PGN signals to human-readable names and value layouts.
A worked example ships in [`configs/cm2450k.example.json`](configs/cm2450k.example.json).
If omitted, the analyzer falls back to generic names and hex values.

---

## Getting started

### Prerequisites

- [Rust](https://rustup.rs) (any recent stable toolchain)

### Build

```bash
cargo build --release
```

Binaries land in `target/release/`:

- `uds-cli` — command-line analyzer
- `uds-analyzer` — GUI

### Try it from the shell

```bash
# Text summary of a trace
./target/release/uds-cli analyze samples/my-trace.txt

# Pretty-printed JSON report to a file (pipeline / CI friendly)
./target/release/uds-cli analyze -d configs/cm2450k.example.json -o report.json --json samples/my-trace.txt

# Every request/response exchange, with DID history evidence
./target/release/uds-cli analyze -v --did-history samples/my-trace.txt
```

### CLI reference

```
uds-cli analyze TRACE [-d|--db DB] [-o|--output PATH] [--json] [--p2-star-unit MS] [-v|--verbose] [--did-history]
```

| Flag | Description |
|---|---|
| `TRACE` | Path to the trace file (auto-detected format) |
| `-d, --db FILE` | Optional JSON trace database (DID/DTC/PGN names & layouts) |
| `-o, --output PATH` | Write the full JSON report to `PATH` |
| `--json` | Print the full JSON report to stdout instead of the text summary |
| `--p2-star-unit MS` | P2\* unit in milliseconds (`1` or `100`); default auto-detect |
| `-v, --verbose` | Print every request/response exchange |
| `--did-history` | Print every DID read with request/response evidence frames |

### GUI

```bash
./target/release/uds-analyzer
```

The GUI loads a trace in the background (large files use a disk-backed index
with progress and cancellation), re-runs the analysis on the fly when you
change the P2\* unit or load a database, and organizes the result into
seven tabs:

| Tab | Contents |
|---|---|
| **Overview** | Trace stats, service breakdown, NRC breakdown, sessions, security access, downloads, timing |
| **Messages** | Filterable request/response exchange table with decoded detail pane |
| **Sessions** | Diagnostic session timeline, security-access flows, download sessions |
| **DIDs & DTCs** | DID read table, UDS DTCs, J1939 DM1/DM2 fault codes |
| **DID History** | Per-DID read history with timestamps and failure counts |
| **CAN Traffic** | J1939 PGN decoding, address translation, per-ID statistics |
| **Anomalies** | Severity-tagged findings with expandable evidence |

A sample of the CLI's text output lives in [`gui_output.txt`](gui_output.txt).

---

## Architecture

```
uds-trace-analyzer/
├── Cargo.toml                  # workspace: MIT, Rust 2021
├── configs/
│   └── cm2450k.example.json    # example DID / PGN database
├── docs/
│   └── usage.md                # detailed usage & reference docs
├── crates/
│   ├── trace-core/             # shared analysis engine
│   │   ├── parser/             #   format auto-detection & parsers
│   │   │   ├── tooltext.rs     #   diagnostic-tool text (incl. mixed UDS/J1939)
│   │   │   ├── formats.rs      #   Vector ASC, candump, CSV/TSV, generic text
│   │   │   └── index.rs        #   disk-backed index, streaming & progress
│   │   ├── isotp.rs            #   ISO 15765-2 reassembly & flow control
│   │   ├── uds/                #   addressing, decoding, DID history, NRC names
│   │   ├── j1939.rs            #   PGN / SA / DA decoding & signal tables
│   │   ├── db.rs               #   JSON trace database (DIDs, DTCs, PGNs)
│   │   └── analysis.rs         #   the analysis report (sessions, timing, anomalies)
│   ├── uds-analyzer-gui/       # egui/eframe front-end
│   └── uds-analyzer-cli/       # clap front-end
```

Pipeline: `parse → endpoint detection → ISO-TP reassembly → UDS decoding →
exchange pairing → analysis report`, all in `trace-core`. The GUI and the CLI
are thin renderers over that report.

---

## Development

```bash
cargo test --workspace   # unit + integration tests (incl. a large mixed-bus sample)
cargo clippy --workspace # (optional)
```

The test suite covers parsers (per-format), ISO-TP edge cases, UDS exchange
pairing rules, DID history semantics and J1939 decoding. An optional
end-to-end test runs when the `UDS_ROMBOOT_TRACE` environment variable points
at a large mixed UDS/J1939 trace.

## Documentation

- [`docs/usage.md`](docs/usage.md) — full usage reference: CLI flags, GUI
  walkthrough tab-by-tab, P2\* unit notes, trace-database format
- [`gui_output.txt`](gui_output.txt) — complete sample `analyze` report

## License

MIT — see [LICENSE](LICENSE).
