# UDS Trace Analyzer — Usage Documentation

> **Generated for:** Phase 6 deliverables  
> **Contents:** full `analyze` output, GUI tab documentation, and CLI subcommand reference

---

## Table of Contents

1. [Quickstart & Building](#quickstart--building)
2. [CLI Reference](#cli-reference)
   - [analyze](#analyze)
   - [diff](#diff)
   - [rca](#rca)
3. [GUI Reference](#gui-reference)
   - [Top Toolbar](#top-toolbar)
   - [Tab-by-Tab Walkthrough](#tab-by-tab-walkthrough)
     - Overview
     - Messages
     - Sessions
     - DIDs & DTCs
     - DID History
     - CAN Traffic
     - Anomalies
     - Diff
     - RCA
4. [Sample Output](#sample-output)
5. [P2\* Unit Note](#p2-star-unit-note)
6. [Trace Database Format](#trace-database-format)

---

## Quickstart & Building

```powershell
# Build release binaries
cd C:\Users\aayus\Desktop\uds-trace-analyzer
cargo build --release

# Run the GUI
.\crates\uds-analyzer-gui\target\release\uds-analyzer-gui.exe
# or: ./uds-analyzer-gui.exe from the repo root if using cargo run

# CLI example: analyze a trace
& ".\crates\uds-analyzer-cli\target\release\uds-cli.exe" analyze "C:\Users\aayus\Desktop\uds-trace-analyzer\samples\2450K module trace 2.txt" > gui_output.txt 2>&1
```

> **Important:** PowerShell rejects bare `&&`/`||` and relative exe paths. Use `& "full\path\to\exe"` for separate commands.

---

## CLI Reference

### `analyze`

```
uds-cli analyze TRACE [-d|--db DB] [-o|--output PATH] [--json] [--p2-star-unit MS] [-v|--verbose] [--did-history]
```

| Flag | Shorthand | Description |
|------|-----------|-------------|
| `TRACE` | — | Positional path to the trace file (required) |
| `-d, --db` | — | Path to a TraceDb JSON file (optional; if omitted, defaults to `<trace>.json` next to the trace) |
| `-o, --output` | — | Output path for text report (default: stdout) |
| `--json` | — | Emit JSON output instead of text |
| `--p2-star-unit MS` | — | P2\* unit in milliseconds (e.g. `1` or `100`); `auto` auto-detects from the trace |
| `-v, --verbose` | — | Print verbose diagnostics (P2\* violations, anomaly details) |
| `--did-history` | — | Show per-DID read/write history (timestamps + NACK counts) |

**Example (captures to `gui_output.txt`):**

```powershell
& "C:\Users\aayus\Desktop\uds-trace-analyzer\target\release\uds-cli.exe" analyze "C:\Users\aayus\Desktop\uds-trace-analyzer\samples\2450K module trace 2.txt" > gui_output.txt 2>&1
```

### `diff`

```
uds-cli diff TRACE_A TRACE_B [-d|--db-a DB_A] [-d|--db-b DB_B] [-o|--output PATH] [--json] [--p2-star-unit MS]
```

| Flag | Description |
|------|-------------|
| `TRACE_A` | Positional path to the baseline trace |
| `TRACE_B` | Positional path to the test trace |
| `-d, --db-a` | Path to a TraceDb JSON for Trace A |
| `-d, --db-b` | Path to a TraceDb JSON for Trace B |
| `-o, --output` | Output path for the DiffReport |
| `--json` | Emit JSON output |
| `--p2-star-unit MS` | P2\* unit in milliseconds; `auto` for auto-detect |

### `rca`

```
uds-cli rca TRACE [-d|--db DB] [--compared TRACE2] [-o|--output PATH] [--json] [--p2-star-unit MS]
```

| Flag | Description |
|------|-------------|
| `TRACE` | Positional path to the primary trace |
| `--compared TRACE2` | Optional second trace for comparative analysis |
| `-d, --db` | Path to a TraceDb JSON |
| `-d, --db-compared` | Path to a TraceDb JSON for the compared trace |
| `-o, --output` | Output path for the RCA report |
| `--json` | Emit JSON output |
| `--p2-star-unit MS` | P2\* unit in milliseconds; `auto` for auto-detect |

---

## GUI Reference

### Top Toolbar

The main window shows a top panel with the following controls:

- **Open Trace…** — File dialog to select a trace file (`.txt`, `.log`, `.asc`, `.csv`). Sets the trace path and starts background loading.
- **Load DB…** — File dialog to select a TraceDb JSON file. Updates `app.db` and triggers `reanalyze()`.
- **P2\* unit combo** — Dropdown with options `auto`, `1 ms`, `100 ms`. Selects the unit for P2\* violations and anomaly detection.

When a trace is loaded, analysis runs on a background thread. When both Trace A and Trace B are loaded (Diff tab) or when the RCA analysis conditions are met, the view updates automatically.

---

### Tab-by-Tab Walkthrough

The GUI contains **9 tabs** accessible via a tab bar (using `#[pane(id="tab_name")]` scroll containers).

#### 1. Overview

Sections (rendered via `section_title` UI blocks):

| Section | Content |
|---|---|
| Trace | Duration, frame count, endpoint addresses, ISO-TP issue count |
| Requests | UDS service method breakdown (counts per SID) |
| Negative responses | NRC breakdown for failed responses |
| Diagnostic sessions | Active sessions with P2/P2\* values |
| Security access | Level outcomes (rejected / accepted with seed/key) |
| Download sessions | Transfer session summary (addr, size, blocks, rate) |
| Timing | P2/P2\* settings, violation counts, slowest exchanges |

#### 2. Messages

| Control | Description |
|---|---|
| Filter text box | Typed filter; matches against UDS service / NRC / DID / payload text |
| **Errors / negatives only** checkbox (`app.errors_only`) | Toggles display of only error / negative-response rows |
| Exchange table | Rows show request/response pairs; click a row to see detail |
| Detail pane (right) | Shows decoded payload fields for the selected exchange |

Sections:

- **Exchanges** — table of all request/response pairs with timestamps, SIDs, and status
- **Detail** — decoded fields when a row is selected

#### 3. Sessions

Sections:

- **Diagnostic sessions** — each session start/stop with P2/P2\* values
- **Security access flows** — seed/key exchange records
- **Download sessions** — each download transfer session summary

#### 4. DIDs & DTCs

Sections:

- **Data identifier reads** — table of each DID read: DID value, # of reads, # of negative responses, sample payload text (e.g., ASCII strings)
- **UDS DTCs** — any stored Diagnostic Trouble Codes with FMI/codes
- **J1939 DM1/DM2 fault codes** — PGN-extracted fault code listings from J1939 signals

#### 5. DID History

- Per-DID read/write history showing timestamps, success/failure, and NACK counts
- Configurable via `app.did_filter` and `app.did_response_order` state

#### 6. CAN Traffic

This tab renders via `can_view.rs` and provides:

- **J1939 PGN extraction** — PGNs are decoded from 29‑bit CAN IDs; signal values for engine speed, vehicle speed, etc. are shown
- **`can_filter` text search** — filter by CAN ID or PGN name
- **"Show all CAN IDs"** button — toggles visibility of all CAN IDs vs. the top‑N by frame count
- **Table columns**: ID (hex), Type (UDS diagnostic / J1939 PGN / 29‑bit / 11‑bit), PGN name (when applicable), Source DA, Destination DA / broadcast, Frame count, Last‑seen timestamp
- **J1939 address conversion**: `j1939_address` shows SA → DA / broadcast translation

#### 7. Anomalies

- Lists detected anomalies from the analysis run (no‑response, P2\* violations, implausibly fast responses, security anomalies, session anomalies, counter jumps, download anomalies, gateway routing anomalies)
- Each anomaly has a severity/confidence tag and brief reasoning
- Click-to-expand shows evidence frames / timestamps

Sections derived from `AnalysisReport.anomalies`: error / warning / info classifications.

#### 8. Diff

Rendered via `diff_view.rs`. Controls and layout:

- **Trace A (Baseline)** panel — button **"Load Trace A…"** triggers `app.start_diff_load("a")`; optional **"Load DB A…"** for a TraceDb
- **Trace B (Test)** panel — button **"Load Trace B…"** triggers `app.start_diff_load("b")`; optional **"Load DB B…"** for a TraceDb
- When **both** Trace A and Trace B are loaded, the diff analysis runs automatically (via `app.reanalyze_diff()`)
- **Diff report sections** (rendered after analysis):

| Section | Content |
|---|---|
| Frame count & payload comparison | Number of frames differing, payload change stats |
| DID read comparison | Values and timing differences per DID |
| Ti**ng** diff | Timing deltas between corresponding exchanges |

_No explicit "Compare" button exists — analysis is triggered automatically when both traces are loaded._

#### 9. RCA (Root Cause Analysis)

Rendered via `rca_view.rs`. Controls and layout:

- **Load Trace…** button — `"Load Trace…"` triggers `app.start_rca_load("main")`; optional **"Load DB…"** for a TraceDb
- **Compared With (Optional)…** button — `"Load Compared Trace…"` triggers `app.start_rca_load("compared")`; optional **"Load DB Compared…"**
- When a main trace and an optional compared trace are loaded, RCA analysis runs automatically (via `app.reanalyze_rca()`)
- **Hypotheses list** — each hypothesis has:
  - **Confidence**: `High` / `Medium` / `Low`
  - **Reasoning**: brief text explaining the causal chain
  - **Evidence**: frame references or DID mismatches supporting the hypothesis
- No explicit **"Analyze"** button — analysis is triggered when the required traces are loaded.

> **Note:** A panic crash fix was applied to the RCA tab (ensuring UI does not panic when no traces are loaded). The view now safely guards against `None`/`empty` states.

---

## Sample Output

The file `gui_output.txt` captures the **full `analyze`** text report. Example contents (trimmed for brevity):

```
UDS Trace Analyzer
==================
Format:         diagnostic-tool text trace
Duration:       353.554 s  (410358 frames, 6178 UDS messages, 2147 exchanges)
CAN ID setup:   standard UDS addressing (18DAxxxx / 7E0-7EF)
Endpoints:      client 0x18DA5BF1  <->  server 0x18DAF15B
ISO-TP:         0 issue(s)

Requests:
        2  0x10 DiagnosticSessionControl
        1  0x11 ECUReset
        1  0x19 ReadDTCInformation
      184  0x22 ReadDataByIdentifier
        4  0x27 SecurityAccess
        2  0x31 RoutineControl
        4  0x34 RequestDownload
     1882  0x36 TransferData
        4  0x37 RequestTransferExit
       63  0x3E TesterPresent

Negative responses:
        1  0x11 requestCorrectlyReceivedResponsePending
      156  0x22 requestOutOfRange
        1  0x27 incorrectMessageLengthOrInvalidFormat
        1  0x27 subFunctionNotSupported
        3  0x31 requestCorrectlyReceivedResponsePending
     1881  0x36 requestCorrectlyReceivedResponsePending

Diagnostic sessions:
  00:23:21.326414  03 extended   P2=1000 ms  P2*=100 (x1 -> 100 ms)
  00:25:07.228895  02 programming   P2=1000 ms  P2*=100 (x1 -> 100 ms)

Security access:
  level 5: rejected: incorrectMessageLengthOrInvalidFormat
  level 3: accepted, seed 61 2E 53 6F, key 16 bytes

Download sessions:
  #1  addr 0x02000000  size 0x10  blocks 1  16 bytes  175.196 ms  91 B/s  max block 1498
  ...

Timing:
  P2=1000 ms  P2*=100 (unit 1 ms -> 100 ms)
  P2 violations: 0   P2* violations: 85   implausibly fast responses: 259
  Slowest exchanges:
    00:25:09.608599  0x31 RoutineControl  1.403 s (2 pending)
    ...

Anomalies (3):
  [ERROR] no response to ReadDTCInformation (SID 0x19)
  [WARN ] 85 response(s) exceeded the announced P2* time (100 ms, unit 10 ms) — check the p2_star_unit_ms setting if the ECU uses 100 ms units
  [INFO ] 259 response(s) arrived faster than 1000 µs — physically implausible on real CAN; the trace may be replayed/simulated or the timestamps coarse

DID reads (55):
  0x0104                               auto   17564558  (1 reads)
  0x011B                               auto   -  (1 reads  [1 negative])
  0x0145                               auto   33818372  (2 reads)
  ... (55 entries total, many with negative-response counts)
Frames classified: 410358 diagnostic, 0 other CAN (retained, not UDS decoded)
```

> **Location:** `C:\Users\aayus\Desktop\uds-trace-analyzer\gui_output.txt`

---

## P2\* Unit Note

The P2\* (`P2 star`) timing parameter controls anomaly detection thresholds (implausibly fast responses, P2\* violations).

- **`auto`**: The analyzer auto-detects the unit from the trace metadata.
- **`1 ms`** / **`100 ms`**: Manually set the unit. The default for the sample trace is `100 ms` (unit `100`).
- The P2\* unit combo in the top toolbar sets this value globally; changing it re-runs the analysis on the existing trace.

---

## Trace Database Format

The `TraceDb` is a JSON structure storing per-UDS-service mappings, DID definitions, and J1939 PGN signal tables. It is emitted automatically when `--json` is used with `analyze`, or can be authored manually.

A minimal example (serialized via `TraceDb::to_json_str()`):

```json
{
  "did_definitions": [...],
  "j1939_pgn_signals": [...],
  "service_map": {...}
}
```

The CLI and GUI both accept a DB path via `-d/--db`. If omitted, the system attempts to auto‑generate one next to the trace file.

---

## Appendix: Tab Enum

The GUI `Tab` enum defines 9 tabs (in order):

```rust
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
```

Each tab uses a `#[pane(id="tab_name")]` scroll container for consistent layout across all views.

---
