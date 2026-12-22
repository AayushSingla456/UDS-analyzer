# UDS Trace Analyzer

## Accelera milestone: mixed-bus traces and DID timeline

- Accelera RP1210 text captures accept short classic-CAN payloads (0–8 bytes).
- Standard physical UDS IDs (`18DAxxxx`, `7E0`–`7EF`) are decoded as ISO-TP;
  other CAN frames are retained and counted, but are not interpreted as UDS.
  Custom diagnostic IDs and functional-addressed request correlation are not yet supported.
- **DID Timeline** preserves every ReadDataByIdentifier exchange, including repeats,
  negative responses, pending chains, unanswered requests, and unpaired responses.
  Filter by DID, name, CAN ID, or result; switch between request order and response
  arrival order. Select `#` to inspect full UDS bytes and original CAN frames/lines.
- JSON reports include `did_history`, with timestamps, CAN IDs, source lines,
  frame counters, complete payloads, response order, and elapsed times.
- `uds-cli trace.txt --did-history` prints the history; `--json -o report.json`
  exports it. Unknown DID values in the timeline remain raw. Explicit database
  types enable decoding; automatic interpretations are labeled tentative.
- Multi-DID responses remain intact and are labeled as requiring record layouts;
  their values are not guessed or split by searching for identifier-like bytes.
- No configured file-size cap. The current implementation still retains frames
  in memory; bounded-memory disk indexing is a later development phase.
- The leading export byte is retained as a flag/channel field; its meaning
  depends on the logger and is not established by these captures alone.

Run the optional second real-trace integration test in PowerShell:

```powershell
$env:UDS_ROMBOOT_TRACE = 'C:\Users\aayus\Downloads\2450A module Romboot trace.txt'
cargo test --workspace
```

Desktop analyzer for UDS (ISO 14229) traces captured from automotive diagnostic
tools. Point it at a trace and it tells you *everything* that happened:
sessions, security access, firmware download sessions, response timing,
negative responses, DID reads, DTCs — and everything that looks wrong.

## What it decodes

| Layer | Details |
|---|---|
| Trace file | diagnostic-tool text format: `counter: @HH:MM:SS.ffffff: flag <CAN id> <8 data bytes>` (29-bit IDs; other formats can be added as new `TraceParser` impls) |
| Transport | ISO 15765-2 (ISO-TP): SF/FF/CF/FC reassembly with full validation — sequence continuity (incl. 0xF→0 wrap), length checks, missing flow controls, orphan CFs, incomplete-at-EOF |
| Application | UDS (ISO 14229-1): all common SIDs (0x10, 0x11, 0x14, 0x19, 0x22, 0x27, 0x2E, 0x31, 0x34, 0x36, 0x37, 0x3E, …), every Annex A NRC by name, request↔response pairing incl. `responsePending` (0x78) chains, SID-matched pairing that survives silently-dropped requests |
| Analysis | session flow, security-access flows (seed/key, per level), download sessions (address, size, blocks, throughput, block-counter continuity, max-block compliance), P2/P2\* timing with configurable P2\* units, DID value interpretation (ASCII/int/raw), 3-byte DTC decoding (P/C/B/U), anomaly detector |

## Crates

| Crate | Purpose |
|---|---|
| `trace-core` | pure library — parsing, ISO-TP, UDS decoding, analysis, JSON DB profiles |
| `uds-analyzer-gui` | egui desktop app → `uds-analyzer.exe` |
| `uds-analyzer-cli` | command-line analyzer / report generator → `uds-cli.exe` |

## Build

Requires Rust (tested with rustup on Windows, GNU toolchain):

```sh
cargo build --release
# binaries in target/release/
```

## CLI

```sh
# text summary
uds-cli "trace.txt"

# with a DID/DTC database profile + JSON report export
uds-cli "trace.txt" --db configs\cm2450k.example.json -o report.json

# full JSON to stdout, every exchange listed
uds-cli "trace.txt" --json --verbose

# force P2* unit interpretation (ECUs differ: 1 ms vs 100 ms units)
uds-cli "trace.txt" --p2-star-unit 100
```

## GUI

```sh
uds-analyzer.exe
```

1. **Open Trace…** — loads and analyzes (multi-MB traces parse in ~2 s)
2. **Load DB…** — optional JSON profile for DID/DTC/routine names
3. Tabs: **Overview**, **Messages** (filterable exchange list + byte-level
   detail per exchange), **Sessions & Flows**, **DIDs & DTCs**, **Anomalies**

## Database profile (JSON)

```json
{
  "module_name": "CM2450K",
  "p2_star_unit_ms": 100,
  "dids": {
    "86CA": { "name": "Software status", "type": "u32" },
    "22A7": { "name": "Part number", "type": "ascii" }
  },
  "routines":       { "FF00": { "name": "Pre-flash erase" } },
  "security_levels": { "3":   { "name": "Flashing level" } },
  "dtcs":           { "P0562": { "name": "System voltage low" } }
}
```

DID `type`: `auto` (default), `raw`, `ascii`, `u8`, `u16`, `u32`, `u64`.
Keys are normalized (`0x86ca`, `86CA`, `86ca` all work).
See `configs/cm2450k.example.json`.

## Tests

```sh
cargo test --workspace
```

44 tests: parser, ISO-TP edge cases, UDS decoding, pairing, analysis,
plus an integration test that decodes a real 410,358-frame firmware-flash
trace end-to-end (place trace files in `samples/`, gitignored).

## Known quirks handled (from real traces)

- ECUs that announce `P2*` in 100 ms units instead of ms → configurable, with
  a warning that points at the setting when violations appear
- `0x74` responses with nibble-swapped length-format identifiers
- Requests the ECU silently never answers → reported, and kept from stealing
  a later response (SID-matched pairing)
- Replayed/simulated traces with physically impossible (~280 µs) response
  times → flagged as info, not treated as real timing
