use std::io::Cursor;
use trace_core::{
    parser::{tooltext::ToolTextParser, TraceParser},
    uds::{build_exchanges, classify, history},
    CanFrame,
};

#[test]
fn short_can_frames_keep_the_identifier_and_payload() {
    let first = "1: @00:00:00: 01 18 ea ff fe 00 ee 00";
    let mut rest = Cursor::new(
        "2: @00:00:01: 01 18 da f1 5b 03 62 f1 90 00 00 00 00\n3: @00:00:02: 01 18 ea ff fe\n",
    );
    let parsed = ToolTextParser.parse(first, &mut rest).unwrap();
    assert_eq!(parsed.frames[0].id, 0x18EAFFFE);
    assert_eq!(parsed.frames[0].data, vec![0, 0xEE, 0]);
    assert_eq!(parsed.frames[1].data.len(), 8);
    assert!(parsed.frames[2].data.is_empty());
}

fn sf(id: u32, seq: u64, channel: u8, payload: &[u8]) -> CanFrame {
    let mut bytes = vec![payload.len() as u8];
    bytes.extend_from_slice(payload);
    let mut f = CanFrame::new(seq, seq * 1000, id, true, bytes);
    f.channel = Some(channel);
    f
}

#[test]
fn history_preserves_repeats_arrival_order_endpoints_and_unknown_values() {
    let frames = vec![
        sf(0x18DA5BF1, 1, 1, &[0x22, 0xF1, 0x90]),
        sf(0x18DA5BF1, 2, 1, &[0x22, 0xF1, 0x91]),
        sf(0x18DAF15B, 3, 1, &[0x62, 0xF1, 0x91, 0x41]),
        sf(0x18DAF15B, 4, 1, &[0x62, 0xF1, 0x90, 0x42]),
        sf(0x18DA5BF1, 5, 1, &[0x22, 0xF1, 0x90]),
        // Same DID on wrong channel must not steal the open request.
        sf(0x18DAF15B, 6, 2, &[0x62, 0xF1, 0x90, 0x43]),
        // Different ECU must not steal it either.
        sf(0x18DAF160, 7, 1, &[0x62, 0xF1, 0x90, 0x44]),
        sf(0x18DAF15B, 8, 1, &[0x7F, 0x22, 0x78]),
        sf(0x18DAF15B, 9, 1, &[0x7F, 0x22, 0x31]),
        sf(0x18DA5BF1, 10, 1, &[0x22, 0xF1, 0x92]),
    ];
    let tp = trace_core::reassemble(&frames);
    let exchanges = build_exchanges(&classify(&tp.messages));
    let rows = history::build(&exchanges, None);
    assert_eq!(rows.len(), 6);
    assert_eq!(rows[0].response_order, Some(2));
    assert_eq!(rows[1].response_order, Some(1));
    assert_eq!(rows[0].value_hex.as_deref(), Some("42"));
    assert!(rows[0].interpretation.is_none());
    assert_eq!(rows[2].pending.len(), 1);
    assert!(rows[2].result.contains("0x31"));
    assert_eq!(rows[2].response.as_ref().unwrap().frame_counters, vec![9]);
    assert!(rows.last().unwrap().result.contains("No response"));
}

#[test]
fn multi_did_values_are_not_guessed() {
    let frames = vec![
        sf(0x18DA5BF1, 1, 1, &[0x22, 0xF1, 0x90, 0xF1, 0x91]),
        sf(
            0x18DAF15B,
            2,
            1,
            &[0x62, 0xF1, 0x90, 0x41, 0xF1, 0x91, 0x42],
        ),
    ];
    let rows = history::build(
        &build_exchanges(&classify(&trace_core::reassemble(&frames).messages)),
        None,
    );
    assert_eq!(rows[0].dids, vec!["0xF190", "0xF191"]);
    assert!(rows[0].value_hex.is_none());
    assert!(rows[0]
        .interpretation
        .as_ref()
        .unwrap()
        .contains("layouts required"));
}

#[test]
fn flow_status_uses_low_nibble() {
    for (byte, expected) in [
        (0x30, trace_core::isotp::FlowStatus::ContinueToSend),
        (0x31, trace_core::isotp::FlowStatus::Wait),
        (0x32, trace_core::isotp::FlowStatus::Overflow),
    ] {
        let f = CanFrame::new(1, 0, 0x18DAF15B, true, vec![byte, 0, 0]);
        assert_eq!(
            trace_core::reassemble(&[f]).flow_controls[0].status,
            expected
        );
    }
}

#[test]
fn mixed_traffic_cannot_create_diagnostic_messages() {
    let frames = vec![
        sf(0x18DA5BF1, 1, 1, &[0x22, 0xF1, 0x90]),
        sf(0x0CF0045B, 2, 1, &[0x62, 0xF1, 0x90, 0xFF]),
        sf(0x18DAF15B, 3, 1, &[0x62, 0xF1, 0x90, 0x42]),
    ];
    let tp = trace_core::isotp::reassemble_iter(
        frames
            .iter()
            .filter(|f| trace_core::uds::addressing::diagnostic_id(f.id, f.extended)),
    );
    assert_eq!(tp.messages.len(), 2);
    assert!(tp.issues.is_empty());
    assert_eq!(build_exchanges(&classify(&tp.messages)).len(), 1);
}

#[test]
fn proprietary_ids_in_csv_are_detected_end_to_end() {
    let path = std::env::temp_dir().join("uds_analyzer_proprietary_test.csv");
    std::fs::write(
        &path,
        "Time (s),CAN ID,Data,Channel\n\
         0.001,0x0CF0045B,62 F1 90 42 00 00 00 00,1\n\
         0.002,0x123,03 22 F1 90,1\n\
         0.003,0x456,04 62 F1 90 42,1\n",
    )
    .unwrap();
    let analysis = trace_core::analyze_file(&path).unwrap();
    let report = trace_core::analyze(&analysis, None, &Default::default());
    assert_eq!(report.summary.frames, 3);
    assert_eq!(report.summary.uds_messages, 2);
    assert_eq!(
        report.summary.diagnostic_method,
        "inferred UDS request/response correlation (1 matched exchange(s))"
    );
    assert_eq!(report.summary.client_id, Some(0x123));
    assert_eq!(report.summary.server_id, Some(0x456));
    assert_eq!(report.did_history.len(), 1);
    assert_eq!(
        report.did_history[0].response.as_ref().unwrap().can_id,
        "0x00000456"
    );
    assert_eq!(report.did_history[0].value_hex.as_deref(), Some("42"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn rejects_oversized_can_payload_without_a_file_size_limit() {
    let first = "1: @00:00:00: 01 18 da 5b f1 03 22 f1 90 00 00 00 00";
    let mut rest = Cursor::new("2: @00:00:01: 01 18 da 5b f1 00 00 00 00 00 00 00 00 00\n");
    let error = ToolTextParser
        .parse(first, &mut rest)
        .unwrap_err()
        .to_string();
    assert!(error.contains("line 2"));
    assert!(error.contains("0–8 data bytes"));
}

#[test]
fn romboot_mixed_bus_trace() {
    let Ok(path) = std::env::var("UDS_ROMBOOT_TRACE") else {
        return;
    };
    let a = trace_core::analyze_file(std::path::Path::new(&path)).unwrap();
    let report = trace_core::analyze(&a, None, &Default::default());
    assert_eq!(report.summary.frames, 528_338);
    assert_eq!(report.summary.diagnostic_frames, 391_827);
    assert_eq!(report.summary.other_can_frames, 136_511);
    assert_eq!(report.summary.iso_tp_issues, 0);
    assert_eq!(report.downloads.len(), 4);
    assert_eq!(
        report
            .downloads
            .iter()
            .map(|d| d.block_count)
            .sum::<usize>(),
        1797
    );
    assert_eq!(report.did_history.len(), 155);
}
