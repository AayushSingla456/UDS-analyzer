//! UDS (ISO 14229) application layer: message classification, service
//! decoding and request/response pairing.

pub mod addressing;
pub mod decode;
pub mod display;
pub mod history;
pub mod tables;

use crate::isotp::IsoTpMessage;

pub use decode::DecodedService;

/// Whether a UDS message is a request, a positive response or a negative one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Request,
    PositiveResponse,
    NegativeResponse,
}

/// One decoded UDS message (a reassembled ISO-TP message carrying UDS content).
#[derive(Debug, Clone)]
pub struct UdsMessage {
    /// The underlying reassembled transport message.
    pub tp: IsoTpMessage,
    pub kind: MessageKind,
    /// The SID byte as sent (for responses: 0x50/0x7F/...; for requests: the service).
    pub sid: u8,
    /// For negative responses: the rejected SID. For positive responses: `sid - 0x40`.
    /// For requests: `sid`.
    pub requested_sid: Option<u8>,
    /// Negative response code (negative responses only).
    pub nrc: Option<u8>,
    /// Service-specific parameter decoding (None for negative responses).
    pub decoded: Option<DecodedService>,
}

impl UdsMessage {
    /// Human-readable service name for display (e.g. "ReadDataByIdentifier").
    pub fn service_name(&self) -> String {
        tables::describe_sid(self.sid)
    }

    /// NRC name for negative responses, if known.
    pub fn nrc_name(&self) -> Option<String> {
        self.nrc.and_then(tables::nrc_name).map(str::to_string)
    }

    /// Start timestamp of the message (first frame), microseconds.
    pub fn start_us(&self) -> u64 {
        self.tp.start.timestamp_us
    }
}

/// Classifies reassembled ISO-TP messages into UDS messages and decodes them.
/// Messages with an empty payload are skipped (already flagged as malformed).
pub fn classify(tp_messages: &[IsoTpMessage]) -> Vec<UdsMessage> {
    let mut out = Vec::with_capacity(tp_messages.len());
    for tp in tp_messages {
        if tp.payload.is_empty() {
            continue;
        }
        let sid = tp.payload[0];
        let (kind, requested_sid, nrc) = if sid == 0x7F {
            (
                MessageKind::NegativeResponse,
                tp.payload.get(1).copied(),
                tp.payload.get(2).copied(),
            )
        } else if (0x40..=0x7E).contains(&sid) || (0xC0..=0xCF).contains(&sid) {
            (
                MessageKind::PositiveResponse,
                Some(sid.wrapping_sub(0x40)),
                None,
            )
        } else {
            (MessageKind::Request, Some(sid), None)
        };
        let decoded = match kind {
            MessageKind::Request => decode::decode_request(sid, &tp.payload[1..]),
            MessageKind::PositiveResponse => decode::decode_response(sid, &tp.payload[1..]),
            MessageKind::NegativeResponse => None,
        };
        out.push(UdsMessage {
            tp: tp.clone(),
            kind,
            sid,
            requested_sid,
            nrc,
            decoded,
        });
    }
    out
}

/// The two diagnostic endpoints of a trace, inferred from who sent requests
/// (client/tester) and who sent responses (server/ECU).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Endpoints {
    pub client_id: Option<u32>,
    pub server_id: Option<u32>,
}

pub fn endpoints(messages: &[UdsMessage]) -> Endpoints {
    let mut client: Option<u32> = None;
    let mut client_votes = 0usize;
    let mut server: Option<u32> = None;
    let mut server_votes = 0usize;
    for m in messages {
        let target = match m.kind {
            MessageKind::Request => &mut client_votes,
            _ => &mut server_votes,
        };
        let slot = match m.kind {
            MessageKind::Request => &mut client,
            _ => &mut server,
        };
        if *slot == Some(m.tp.sender_id) {
            *target += 1;
        } else {
            *slot = Some(m.tp.sender_id);
            *target = 1;
        }
    }
    Endpoints {
        client_id: if client_votes > 0 { client } else { None },
        server_id: if server_votes > 0 { server } else { None },
    }
}

/// A request paired with its response(s), including any chain of
/// `requestCorrectlyReceivedResponsePending` (NRC 0x78) notifications.
#[derive(Debug, Clone)]
pub struct Exchange {
    /// The request (None for unsolicited responses).
    pub request: Option<UdsMessage>,
    /// False for requests with the suppressPosRspMsgIndicationBit set.
    pub expects_response: bool,
    /// 0x78 responsePending notifications, in arrival order.
    pub pending: Vec<UdsMessage>,
    /// The final response (None if the request went unanswered).
    pub response: Option<UdsMessage>,
}

impl Exchange {
    /// Elapsed time from the request's first frame to the first response
    /// (the 0x78, if any, counts as the first response), in microseconds.
    pub fn first_response_delta_us(&self) -> Option<u64> {
        let req = self.request.as_ref()?;
        let first = self.pending.first().or(self.response.as_ref())?;
        Some(first.start_us().saturating_sub(req.start_us()))
    }

    /// Elapsed time from the request's first frame to the final response,
    /// in microseconds.
    pub fn final_response_delta_us(&self) -> Option<u64> {
        let req = self.request.as_ref()?;
        let resp = self.response.as_ref()?;
        Some(resp.start_us().saturating_sub(req.start_us()))
    }
}

/// Pairs requests with responses. A response is matched to the oldest open
/// request whose SID equals the response's `requested_sid` — SID matching
/// keeps an unanswered request (e.g. one the ECU silently dropped) from
/// stealing a later response. Unanswered requests keep `response: None`;
/// unsolicited responses become exchanges without a request.
pub fn build_exchanges(messages: &[UdsMessage]) -> Vec<Exchange> {
    build_exchanges_with(messages, &|a, b| addressing::peers(a, b))
}

/// Like [`build_exchanges`], but with a caller-supplied endpoint-peer check.
/// This supports proprietary addressing inferred for generic traces.
pub fn build_exchanges_with(
    messages: &[UdsMessage],
    peers: &dyn Fn(u32, u32) -> bool,
) -> Vec<Exchange> {
    let mut exchanges: Vec<Exchange> = Vec::new();
    // Indices of exchanges still awaiting their final response.
    let mut open: Vec<usize> = Vec::new();

    for msg in messages {
        match msg.kind {
            MessageKind::Request => {
                let expects = match &msg.decoded {
                    Some(DecodedService::TesterPresent(tp)) => {
                        !tp.suppress_response.unwrap_or(false)
                    }
                    _ => true,
                };
                exchanges.push(Exchange {
                    request: Some(msg.clone()),
                    expects_response: expects,
                    pending: Vec::new(),
                    response: None,
                });
                if expects {
                    open.push(exchanges.len() - 1);
                }
            }
            MessageKind::NegativeResponse | MessageKind::PositiveResponse => {
                let target_sid = msg.requested_sid;
                // `find` yields the exchange index itself (not a position in
                // the open list).
                let idx = open.iter().copied().find(|&i| {
                    exchanges[i].request.as_ref().is_some_and(|r| {
                        r.requested_sid == target_sid
                            && r.tp.start.channel == msg.tp.start.channel
                            && peers(r.tp.sender_id, msg.tp.sender_id)
                            && (msg.sid != 0x62
                                || r.tp.payload.get(1..3) == msg.tp.payload.get(1..3))
                    })
                });
                let is_pending = msg.kind == MessageKind::NegativeResponse && msg.nrc == Some(0x78);
                match idx {
                    Some(i) if is_pending => {
                        // responsePending: attach and keep the request open
                        exchanges[i].pending.push(msg.clone());
                    }
                    Some(i) => {
                        exchanges[i].response = Some(msg.clone());
                        open.retain(|&x| x != i);
                    }
                    None => exchanges.push(Exchange {
                        request: None,
                        expects_response: false,
                        pending: if is_pending {
                            vec![msg.clone()]
                        } else {
                            Vec::new()
                        },
                        response: if is_pending { None } else { Some(msg.clone()) },
                    }),
                }
            }
        }
    }
    exchanges
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isotp::reassemble;
    use crate::model::CanFrame;

    const T: u32 = 0x18DA5BF1; // tester
    const E: u32 = 0x18DAF15B; // ECU

    /// Builds an IsoTpMessage from raw frame bytes (single frame only).
    fn sf(id: u32, seq: u64, ts: u64, data: &[u8]) -> IsoTpMessage {
        let f = CanFrame::new(seq, ts, id, true, data.to_vec());
        reassemble(&[f]).messages.into_iter().next().unwrap()
    }

    #[test]
    fn rdbi_request_and_response() {
        // 03 22 86 ca ...  -> ReadDataByIdentifier DID 0x86CA
        let m = &classify(&[sf(
            T,
            1,
            0,
            &[0x03, 0x22, 0x86, 0xCA, 0x55, 0x55, 0x55, 0x55],
        )])[0];
        assert_eq!(m.kind, MessageKind::Request);
        assert_eq!(m.sid, 0x22);
        match &m.decoded {
            Some(DecodedService::ReadDataByIdentifier(d)) => assert_eq!(d.did, Some(0x86CA)),
            other => panic!("unexpected: {other:?}"),
        }
        // 07 62 86 ca 00 00 00 04 -> positive response, value 00 00 00 04
        let m = &classify(&[sf(
            E,
            2,
            300,
            &[0x07, 0x62, 0x86, 0xCA, 0x00, 0x00, 0x00, 0x04],
        )])[0];
        assert_eq!(m.kind, MessageKind::PositiveResponse);
        assert_eq!(m.requested_sid, Some(0x22));
        match &m.decoded {
            Some(DecodedService::ReadDataByIdentifier(d)) => {
                assert_eq!(d.did, Some(0x86CA));
                assert_eq!(d.value.as_deref(), Some(&[0x00, 0x00, 0x00, 0x04][..]));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn negative_response_decoding() {
        // 03 7f 22 31 -> negative for 0x22, NRC 0x31 (requestOutOfRange)
        let m = &classify(&[sf(
            E,
            1,
            0,
            &[0x03, 0x7F, 0x22, 0x31, 0x00, 0x00, 0x00, 0x00],
        )])[0];
        assert_eq!(m.kind, MessageKind::NegativeResponse);
        assert_eq!(m.requested_sid, Some(0x22));
        assert_eq!(m.nrc, Some(0x31));
        assert_eq!(m.nrc_name().as_deref(), Some("requestOutOfRange"));
        assert!(m.decoded.is_none());
    }

    #[test]
    fn session_control_with_timing() {
        // 02 10 03 -> extendedDiagnosticSession
        let m = &classify(&[sf(
            T,
            1,
            0,
            &[0x02, 0x10, 0x03, 0x55, 0x55, 0x55, 0x55, 0x55],
        )])[0];
        match &m.decoded {
            Some(DecodedService::SessionControl(d)) => assert_eq!(d.session, Some(0x03)),
            other => panic!("unexpected: {other:?}"),
        }
        // 06 50 03 03 e8 00 64 -> response: P2=1000 ms, P2*=0x64
        let m = &classify(&[sf(
            E,
            2,
            286,
            &[0x06, 0x50, 0x03, 0x03, 0xE8, 0x00, 0x64, 0x00],
        )])[0];
        match &m.decoded {
            Some(DecodedService::SessionControl(d)) => {
                assert_eq!(d.session, Some(0x03));
                assert_eq!(d.p2_max_ms, Some(1000));
                assert_eq!(d.p2_star_raw, Some(0x64));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn security_access_seed_and_key() {
        // 06 67 05 61 2e 53 6f -> seed response, level 3, seed 61 2E 53 6F
        let m = &classify(&[sf(
            E,
            1,
            0,
            &[0x06, 0x67, 0x05, 0x61, 0x2E, 0x53, 0x6F, 0x00],
        )])[0];
        match &m.decoded {
            Some(DecodedService::SecurityAccess(d)) => {
                assert_eq!(d.sub_function, Some(0x05));
                assert_eq!(d.seed.as_deref(), Some(&[0x61, 0x2E, 0x53, 0x6F][..]));
            }
            other => panic!("unexpected: {other:?}"),
        }
        // key request: 27 06 + 16 key bytes (multi-frame)
        let frames = vec![
            CanFrame::new(
                1,
                0,
                T,
                true,
                vec![0x10, 0x12, 0x27, 0x06, 0x09, 0x68, 0x23, 0x3F],
            ),
            CanFrame::new(2, 100, E, true, vec![0x30, 0, 0, 0, 0, 0, 0, 0]),
            CanFrame::new(
                3,
                200,
                T,
                true,
                vec![0x21, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77],
            ),
            CanFrame::new(
                4,
                300,
                T,
                true,
                vec![0x22, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE],
            ),
        ];
        let tp = reassemble(&frames).messages;
        let m = &classify(&tp)[0];
        match &m.decoded {
            Some(DecodedService::SecurityAccess(d)) => {
                assert_eq!(d.sub_function, Some(0x06));
                assert_eq!(d.key.as_deref().map(|k| k.len()), Some(16));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn request_download_decoding() {
        // 10 0b 34 00 44 02 00 00 + CF (00 00 10 00 00) -> address 0x02000000, size 0x00100000
        let frames = vec![
            CanFrame::new(
                1,
                0,
                T,
                true,
                vec![0x10, 0x0B, 0x34, 0x00, 0x44, 0x02, 0x00, 0x00],
            ),
            CanFrame::new(2, 100, E, true, vec![0x30, 0, 0, 0, 0, 0, 0, 0]),
            CanFrame::new(
                3,
                200,
                T,
                true,
                vec![0x21, 0x00, 0x00, 0x10, 0x00, 0x00, 0x55, 0x55],
            ),
        ];
        let tp = reassemble(&frames).messages;
        let m = &classify(&tp)[0];
        match &m.decoded {
            Some(DecodedService::RequestDownload(d)) => {
                assert_eq!(d.data_format_identifier, Some(0x00));
                assert_eq!(d.address_and_length_format, Some(0x44));
                assert_eq!(d.address, Some(0x0200_0000));
                assert_eq!(d.size, Some(0x0010_0000));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn download_response_max_block_with_nibble_quirk() {
        // 04 74 20 05 da -> LFI 0x20 (high nibble 2) -> max block 0x05DA = 1498
        // (matches the real trace: every TransferData block is exactly 1498 bytes)
        let m = &classify(&[sf(
            E,
            1,
            0,
            &[0x04, 0x74, 0x20, 0x05, 0xDA, 0x00, 0x00, 0x00],
        )])[0];
        match &m.decoded {
            Some(DecodedService::RequestDownload(d)) => {
                assert_eq!(d.length_format_identifier, Some(0x20));
                assert_eq!(d.max_number_of_block_length, Some(1498));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn routine_control_decoding() {
        // 04 31 01 ff 00 -> startRoutine 0xFF00
        let m = &classify(&[sf(
            T,
            1,
            0,
            &[0x04, 0x31, 0x01, 0xFF, 0x00, 0x55, 0x55, 0x55],
        )])[0];
        match &m.decoded {
            Some(DecodedService::RoutineControl(d)) => {
                assert_eq!(d.sub_function, Some(0x01));
                assert_eq!(d.routine_id, Some(0xFF00));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn exchange_pairing_with_response_pending() {
        // request 0x22, then 0x78 pending, then final 0x62
        let msgs = classify(&[
            sf(T, 1, 0, &[0x03, 0x22, 0x86, 0xCA, 0x55, 0x55, 0x55, 0x55]),
            sf(
                E,
                2,
                1000,
                &[0x03, 0x7F, 0x22, 0x78, 0x00, 0x00, 0x00, 0x00],
            ),
            sf(
                E,
                3,
                5000,
                &[0x07, 0x62, 0x86, 0xCA, 0x00, 0x00, 0x00, 0x04],
            ),
        ]);
        let ex = build_exchanges(&msgs);
        assert_eq!(ex.len(), 1);
        assert_eq!(ex[0].pending.len(), 1);
        assert_eq!(ex[0].pending[0].nrc, Some(0x78));
        assert!(ex[0].response.is_some());
        assert_eq!(ex[0].final_response_delta_us(), Some(5000));
        assert_eq!(ex[0].first_response_delta_us(), Some(1000));
    }

    #[test]
    fn unanswered_request_stays_open() {
        // The 0x19 02 FF anomaly from the real sample trace
        let msgs = classify(&[
            sf(T, 1, 0, &[0x03, 0x19, 0x02, 0xFF, 0x55, 0x55, 0x55, 0x55]),
            sf(
                T,
                2,
                2_000_000,
                &[0x02, 0x3E, 0x00, 0x55, 0x55, 0x55, 0x55, 0x55],
            ),
            sf(
                E,
                3,
                2_000_300,
                &[0x02, 0x7E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            ),
        ]);
        let ex = build_exchanges(&msgs);
        // 0x19 unanswered; 0x3E answered (they must not cross-pair)
        assert_eq!(ex.len(), 2);
        assert!(ex[0].response.is_none());
        assert!(ex[1].response.is_some());
    }

    #[test]
    fn suppressed_tester_present_not_paired() {
        let msgs = classify(&[
            // sub-function 0x81: bit 0 set = suppressPosRspMsgIndicationBit
            sf(T, 1, 0, &[0x02, 0x3E, 0x81, 0x55, 0x55, 0x55, 0x55, 0x55]),
            sf(
                T,
                2,
                1000,
                &[0x03, 0x22, 0x86, 0xCA, 0x55, 0x55, 0x55, 0x55],
            ),
            sf(
                E,
                3,
                1300,
                &[0x07, 0x62, 0x86, 0xCA, 0x00, 0x00, 0x00, 0x04],
            ),
        ]);
        let ex = build_exchanges(&msgs);
        assert_eq!(ex.len(), 2);
        assert!(!ex[0].expects_response);
        assert!(ex[0].response.is_none());
        // the 0x62 must pair with the 0x22, not the suppressed 0x3E
        assert_eq!(ex[1].request.as_ref().unwrap().sid, 0x22);
        assert!(ex[1].response.is_some());
    }

    #[test]
    fn endpoint_inference() {
        let msgs = classify(&[
            sf(T, 1, 0, &[0x03, 0x22, 0x86, 0xCA, 0x55, 0x55, 0x55, 0x55]),
            sf(E, 2, 300, &[0x07, 0x62, 0x86, 0xCA, 0x00, 0x00, 0x00, 0x04]),
            sf(T, 3, 400, &[0x02, 0x3E, 0x00, 0x55, 0x55, 0x55, 0x55, 0x55]),
        ]);
        let ep = endpoints(&msgs);
        assert_eq!(ep.client_id, Some(T));
        assert_eq!(ep.server_id, Some(E));
    }
}
