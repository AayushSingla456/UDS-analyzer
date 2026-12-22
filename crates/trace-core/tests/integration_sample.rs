//! Integration test against the real sample trace
//! ("2450K module trace 2.txt" — a full firmware flash of a CM2450K module).
//!
//! The file is looked up via the `UDS_SAMPLE_TRACE` environment variable, or
//! `samples/2450K module trace 2.txt` relative to the workspace root. The test
//! is skipped when no file is present.

use std::collections::HashMap;
use std::path::PathBuf;

use trace_core::uds::decode::DecodedService;
use trace_core::{analyze_file, MessageKind};

fn sample_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("UDS_SAMPLE_TRACE") {
        return Some(PathBuf::from(p));
    }
    let local =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../samples/2450K module trace 2.txt");
    if local.exists() {
        Some(local)
    } else {
        None
    }
}

#[test]
fn analyze_real_sample_trace() {
    let Some(path) = sample_path() else {
        eprintln!("sample trace not found — skipping integration test");
        return;
    };

    let t0 = std::time::Instant::now();
    let analysis = analyze_file(&path).expect("sample trace must parse");
    println!("pipeline time: {:.2?}", t0.elapsed());

    // ---- frame level ----------------------------------------------------
    assert_eq!(analysis.parsed.frames.len(), 410_358);
    assert_eq!(analysis.parsed.lines_skipped, 0);

    let ids: HashMap<u32, usize> =
        analysis
            .parsed
            .frames
            .iter()
            .fold(HashMap::new(), |mut m, f| {
                *m.entry(f.id).or_default() += 1;
                m
            });
    assert_eq!(ids.len(), 2, "expected exactly two CAN IDs: {ids:?}");
    assert_eq!(ids.get(&0x18DA5BF1), Some(&404_432), "tester frame count");
    assert_eq!(ids.get(&0x18DAF15B), Some(&5_926), "ECU frame count");
    assert!(analysis
        .parsed
        .frames
        .iter()
        .all(|f| f.extended && f.dlc() == 8));

    // ---- ISO-TP ----------------------------------------------------------
    // Every first frame must have been followed by a flow control and every
    // message must have reassembled completely.
    let tp_issue_count: usize = analysis
        .reassembled
        .messages
        .iter()
        .map(|m| m.issues.len())
        .sum::<usize>()
        + analysis.reassembled.issues.len();
    println!("ISO-TP issues: {tp_issue_count}");
    assert_eq!(tp_issue_count, 0, "sample trace must be ISO-TP clean");
    assert_eq!(analysis.reassembled.flow_controls.len(), 1_895);

    // ---- UDS messages ----------------------------------------------------
    let mut sid_requests: HashMap<u8, usize> = HashMap::new();
    let mut nrc_counts: HashMap<(u8, u8), usize> = HashMap::new();
    for m in &analysis.messages {
        if m.kind == MessageKind::Request {
            *sid_requests.entry(m.sid).or_default() += 1;
        }
        if let (Some(req), Some(nrc)) = (m.requested_sid, m.nrc) {
            *nrc_counts.entry((req, nrc)).or_default() += 1;
        }
    }

    assert_eq!(sid_requests.get(&0x10), Some(&2), "session controls");
    assert_eq!(sid_requests.get(&0x11), Some(&1), "ECU resets");
    assert_eq!(sid_requests.get(&0x19), Some(&1), "ReadDTCInformation");
    assert_eq!(sid_requests.get(&0x22), Some(&184), "RDBI reads");
    assert_eq!(sid_requests.get(&0x27), Some(&4), "SecurityAccess");
    assert_eq!(sid_requests.get(&0x31), Some(&2), "RoutineControl");
    assert_eq!(sid_requests.get(&0x34), Some(&4), "RequestDownload");
    assert_eq!(sid_requests.get(&0x36), Some(&1_882), "TransferData");
    assert_eq!(sid_requests.get(&0x37), Some(&4), "RequestTransferExit");
    assert_eq!(sid_requests.get(&0x3E), Some(&63), "TesterPresent");

    // Negative responses: 156x requestOutOfRange on 0x22, 1885x responsePending
    assert_eq!(nrc_counts.get(&(0x22, 0x31)), Some(&156));
    assert_eq!(nrc_counts.get(&(0x27, 0x12)), Some(&1));
    assert_eq!(nrc_counts.get(&(0x27, 0x13)), Some(&1));
    let pending_total: usize = nrc_counts
        .iter()
        .filter(|entry| (entry.0).1 == 0x78) // key is (requested_sid, nrc)
        .map(|entry| *entry.1)
        .sum::<usize>();
    assert_eq!(pending_total, 1_885, "total responsePending count");
    assert_eq!(nrc_counts.get(&(0x36, 0x78)), Some(&1_881));

    // ---- exchanges -------------------------------------------------------
    // Exactly one request went unanswered: the 0x19 02 FF DTC report.
    let unanswered: Vec<_> = analysis
        .exchanges
        .iter()
        .filter(|e| e.expects_response && e.response.is_none())
        .collect();
    assert_eq!(
        unanswered.len(),
        1,
        "only the 0x19 request may be unanswered"
    );
    {
        let ex = unanswered[0];
        let req = ex.request.as_ref().unwrap();
        assert_eq!(req.sid, 0x19);
        match &req.decoded {
            Some(DecodedService::ReadDtcInformation(d)) => {
                assert_eq!(d.sub_function, Some(0x02));
                assert_eq!(d.status_mask, Some(0xFF));
            }
            other => panic!("unexpected decode for 0x19: {other:?}"),
        }
    }

    // ---- download sessions ----------------------------------------------
    // Four RequestDownload sessions; every TransferData block must respect
    // the announced max block length and the sequence counter must increment
    // by one (mod 256) within each session.
    let mut sessions: Vec<(u64, Option<u64>, Vec<u8>)> = Vec::new(); // (start_us, max_block, counters)
    let mut current: Option<(u64, Option<u64>, Vec<u8>)> = None;
    for m in &analysis.messages {
        match (&m.kind, &m.decoded) {
            (MessageKind::Request, Some(DecodedService::RequestDownload(_))) => {
                assert!(current.is_none(), "overlapping download sessions");
                // The request carries no maxNumberOfBlockLength; the ECU
                // announces it in the following 0x74 response.
                current = Some((m.start_us(), None, Vec::new()));
            }
            (MessageKind::Request, Some(DecodedService::TransferData(t))) => {
                let Some((_, max_block, counters)) = current.as_mut() else {
                    panic!("TransferData outside a download session");
                };
                if let Some(counter) = t.block_sequence_counter {
                    counters.push(counter);
                }
                // maxNumberOfBlockLength limits the whole TransferData
                // message (SID + counter + data), as announced by the ECU.
                if let Some(mb) = max_block {
                    assert!(
                        (m.tp.payload.len() as u64) <= *mb,
                        "block of {} bytes exceeds maxNumberOfBlockLength {mb}",
                        m.tp.payload.len()
                    );
                }
            }
            (MessageKind::Request, Some(DecodedService::RequestTransferExit(_))) => {
                let (start, max_block, counters) = current.take().expect("exit without download");
                sessions.push((start, max_block, counters));
            }
            (MessageKind::PositiveResponse, Some(DecodedService::RequestDownload(d))) => {
                // 0x74 response: maxNumberOfBlockLength for the open session
                if let Some((_, max_block, _)) = current.as_mut() {
                    assert!(max_block.is_none(), "duplicate 0x74 response");
                    *max_block = d.max_number_of_block_length;
                }
            }
            _ => {}
        }
    }
    assert!(
        current.is_none(),
        "download session left open at end of trace"
    );
    assert_eq!(sessions.len(), 4, "four download sessions");
    for (i, (_, max_block, counters)) in sessions.iter().enumerate() {
        assert_eq!(*max_block, Some(1498), "session {i}: max block length");
        assert!(!counters.is_empty());
        for w in counters.windows(2) {
            assert_eq!(
                w[1],
                w[0].wrapping_add(1),
                "session {i}: block counter break at {w:?}"
            );
        }
    }
    let total_blocks: usize = sessions.iter().map(|(_, _, c)| c.len()).sum();
    assert_eq!(total_blocks, 1_882, "total TransferData blocks");
    let transferred: u64 = sessions
        .iter()
        .map(|(_, _, c)| c.len() as u64 * 1_498)
        .sum();
    println!(
        "downloaded ≈ {transferred} bytes across {} download sessions",
        sessions.len()
    );
    assert!(
        transferred > 2_000_000,
        "expected a multi-MB firmware image"
    );

    // ---- endpoints -------------------------------------------------------
    assert_eq!(analysis.endpoints.client_id, Some(0x18DA5BF1));
    assert_eq!(analysis.endpoints.server_id, Some(0x18DAF15B));

    // ---- analysis report ---------------------------------------------------
    let db =
        trace_core::TraceDb::from_json_str(include_str!("../../../configs/cm2450k.example.json"))
            .expect("example config must be valid JSON");
    let config = trace_core::AnalysisConfig {
        p2_star_unit_ms: Some(100),
        ..Default::default()
    };
    let report = trace_core::analysis::analyze(&analysis, Some(&db), &config);

    assert_eq!(report.summary.frames, 410_358);
    assert_eq!(report.summary.iso_tp_issues, 0);
    assert_eq!(report.sessions.len(), 2, "extended + programming session");
    assert_eq!(report.sessions[0].session, Some(0x03));
    assert_eq!(report.sessions[1].session, Some(0x02));
    assert_eq!(report.sessions[1].p2_max_ms, Some(1000));

    // security: level 5 rejected, level 3 accepted
    assert_eq!(report.security_access.len(), 2);
    let l5 = report
        .security_access
        .iter()
        .find(|f| f.level == 5)
        .unwrap();
    assert!(!l5.accepted);
    let l3 = report
        .security_access
        .iter()
        .find(|f| f.level == 3)
        .unwrap();
    assert!(l3.accepted);
    assert_eq!(l3.seed.as_deref(), Some("61 2E 53 6F"));

    // downloads
    assert_eq!(report.downloads.len(), 4);
    assert!(report.downloads.iter().all(|d| d.exited_cleanly));
    assert!(report.downloads.iter().all(|d| d.counter_breaks == 0));
    assert!(report.downloads.iter().all(|d| d.oversized_blocks == 0));
    let total_bytes: u64 = report.downloads.iter().map(|d| d.transferred_bytes).sum();
    assert!(total_bytes > 2_000_000, "firmware image must be multi-MB");

    // anomalies: exactly the one unanswered 0x19 as an error
    let no_resp: Vec<_> = report
        .anomalies
        .iter()
        .filter(|a| a.kind == "no_response")
        .collect();
    assert_eq!(no_resp.len(), 1);
    assert!(no_resp[0].message.contains("ReadDTCInformation"));

    // timing: single-frame exchanges (TesterPresent, RDBI, ...) answer in
    // ~280 µs — impossible on real CAN (the request frame alone takes ~222 µs
    // at 500 kbit/s). Multi-frame requests transmit for tens of ms, so only
    // the ~260 SF-based exchanges are flagged.
    assert!(
        (200..500).contains(&report.timing.implausibly_fast),
        "expected ~260 implausibly fast SF exchanges, got {}",
        report.timing.implausibly_fast
    );
    // with p2_star_unit_ms = 100 the announced P2* (0x64 -> 10 s) covers all
    // observed responsePending waits
    assert_eq!(report.timing.p2_star_violations, 0);
    assert_eq!(report.timing.p2_violations, 0);

    // DID report: part number + software status via the example DB
    let part = report.did_reads.iter().find(|d| d.did == 0x22A7).unwrap();
    assert_eq!(part.name.as_deref(), Some("Part number"));
    assert!(part.value_ascii.as_deref().unwrap().starts_with("CM2450K"));
    let status = report.did_reads.iter().find(|d| d.did == 0x86CA).unwrap();
    assert_eq!(status.value_u64, Some(4));
    // the ~150 unsupported DIDs must show up as negatives
    let unsupported: usize = report.did_reads.iter().map(|d| d.negatives).sum();
    assert_eq!(unsupported, 156);

    println!(
        "messages: {} | exchanges: {} | frames: {}",
        analysis.messages.len(),
        analysis.exchanges.len(),
        analysis.parsed.frames.len()
    );
    let errors = report
        .anomalies
        .iter()
        .filter(|a| a.severity == trace_core::analysis::Severity::Error)
        .count();
    let warnings = report
        .anomalies
        .iter()
        .filter(|a| a.severity == trace_core::analysis::Severity::Warning)
        .count();
    let infos = report
        .anomalies
        .iter()
        .filter(|a| a.severity == trace_core::analysis::Severity::Info)
        .count();
    println!(
        "anomalies: {} total ({} errors, {} warnings, {} infos)",
        report.anomalies.len(),
        errors,
        warnings,
        infos
    );
    for a in report.anomalies.iter().take(8) {
        println!("  [{:?}] {}: {}", a.severity, a.kind, a.message);
    }

    // the report must be JSON-serializable (CLI export contract)
    let json = serde_json::to_string_pretty(&report).expect("report must serialize");
    assert!(json.contains("CM2450K"));
    println!("report JSON: {} bytes", json.len());
}
