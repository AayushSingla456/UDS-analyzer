//! Diagnostic CAN-ID selection.
//!
//! Standard UDS addressing is preferred (`18DAxxxx` and 11-bit `7DF`/`7E0..7EF`).
//! Other vehicles/tools use proprietary identifiers. If no standard pair is
//! present we infer a request/response pair only when UDS request frames are
//! repeatedly and temporally correlated with matching response frames. That
//! strict check keeps J1939 / raw CAN payloads from being misread as UDS.

use std::collections::{BTreeSet, HashMap, VecDeque};

use crate::model::CanFrame;

pub fn diagnostic_id(id: u32, extended: bool) -> bool {
    if extended {
        id & 0x1FFF_0000 == 0x18DA_0000 || id == 0x18DB_33F1
    } else {
        (0x7DF..=0x7EF).contains(&id)
    }
}

pub fn peers(a: u32, b: u32) -> bool {
    // 29-bit functional OBD request (18DB33F1) -> ECU responses 18DAF1xx.
    if a == 0x18DB_33F1 {
        return b & 0xFFFF_FF00 == 0x18DA_F100;
    }
    if b == 0x18DB_33F1 {
        return a & 0xFFFF_FF00 == 0x18DA_F100;
    }
    if a & 0x1FFF_0000 == 0x18DA_0000 {
        b == (a & 0xFFFF_0000) | ((a & 0xFF) << 8) | ((a >> 8) & 0xFF)
    } else if a == 0x7DF {
        (0x7E8..=0x7EF).contains(&b)
    } else if b == 0x7DF {
        (0x7E8..=0x7EF).contains(&a)
    } else {
        (0x7E0..=0x7E7).contains(&a) && b == a + 8 || (0x7E8..=0x7EF).contains(&a) && b + 8 == a
    }
}

/// The CAN identifiers treated as UDS endpoints for one trace.
#[derive(Debug, Clone, Default)]
pub struct DiagnosticSelection {
    /// All identifiers to feed into ISO-TP reassembly.
    pub ids: BTreeSet<u32>,
    /// Inferred request sender (fallback detection only).
    pub client: Option<u32>,
    /// Inferred response sender (fallback detection only).
    pub server: Option<u32>,
    /// Human-readable description of how the identifiers were chosen.
    pub method: String,
    /// True when standard UDS addressing rules apply.
    pub standard: bool,
}

impl DiagnosticSelection {
    pub fn includes(&self, id: u32) -> bool {
        self.ids.contains(&id)
    }

    pub fn is_peer(&self, a: u32, b: u32) -> bool {
        if self.standard {
            return peers(a, b);
        }
        match (self.client, self.server) {
            (Some(c), Some(s)) => (a == c && b == s) || (a == s && b == c),
            _ => self.ids.contains(&a) && self.ids.contains(&b) && a != b,
        }
    }
}

fn known_request_sid(sid: u8) -> bool {
    matches!(
        sid,
        0x10 | 0x11
            | 0x14
            | 0x19
            | 0x22
            | 0x23
            | 0x24
            | 0x27
            | 0x28
            | 0x29
            | 0x2A
            | 0x2C
            | 0x2E
            | 0x2F
            | 0x31
            | 0x34
            | 0x35
            | 0x36
            | 0x37
            | 0x38
            | 0x3D
            | 0x3E
            | 0x83
            | 0x84
            | 0x85
            | 0x86
            | 0x87
    )
}

/// Extracts the UDS payload from an ISO-TP single frame or first frame.
/// Consecutive frames and flow-control frames are ignored here.
fn uds_start(f: &CanFrame) -> Option<Vec<u8>> {
    let b0 = *f.data.first()?;
    match b0 >> 4 {
        0 => {
            let len = (b0 & 0x0F) as usize;
            if len == 0 || len > 7 || f.data.len() < 1 + len {
                return None;
            }
            Some(f.data[1..1 + len].to_vec())
        }
        1 => {
            if f.data.len() < 3 {
                return None;
            }
            Some(f.data[2..].to_vec())
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct RequestEvent {
    ts: u64,
    sid: u8,
    did: Option<u16>,
}

#[derive(Debug, Clone)]
struct ResponseEvent {
    ts: u64,
    requested: u8,
    did: Option<u16>,
    /// NRC for negative responses (0x78 = responsePending).
    nrc: Option<u8>,
}

/// Maximum request-to-response delay considered for inferred pairs.
const RESPONSE_WINDOW_US: u64 = 15_000_000;
/// Bound the pair search; genuine diagnostic endpoints carry the bulk of
/// request/response looking frames.
const MAX_CANDIDATE_IDS: usize = 64;

fn did_of(sid: u8, payload: &[u8]) -> Option<u16> {
    if sid == 0x22 && payload.len() >= 3 {
        Some(u16::from_be_bytes([payload[1], payload[2]]))
    } else {
        None
    }
}

fn score_pair(reqs: &[RequestEvent], rsps: &[ResponseEvent]) -> (usize, usize) {
    // (timestamp, kind: 0 request / 1 response, event index)
    let mut timeline: Vec<(u64, u8, usize)> = Vec::with_capacity(reqs.len() + rsps.len());
    for (i, r) in reqs.iter().enumerate() {
        timeline.push((r.ts, 0, i));
    }
    for (i, r) in rsps.iter().enumerate() {
        timeline.push((r.ts, 1, i));
    }
    timeline.sort_by_key(|&(ts, kind, idx)| (ts, kind, idx));

    // Unanswered requests grouped by SID, oldest first.
    let mut open: HashMap<u8, VecDeque<usize>> = HashMap::new();
    let mut matches = 0usize;
    let mut did_matches = 0usize;
    for (ts, kind, idx) in timeline {
        if kind == 0 {
            let req = &reqs[idx];
            open.entry(req.sid).or_default().push_back(idx);
        } else {
            let rsp = &rsps[idx];
            let Some(q) = open.get_mut(&rsp.requested) else {
                continue;
            };
            while let Some(&front) = q.front() {
                if ts.saturating_sub(reqs[front].ts) > RESPONSE_WINDOW_US {
                    q.pop_front();
                } else {
                    break;
                }
            }
            if q.is_empty() {
                continue;
            }
            // For a RDBI response, prefer an open request with the same DID.
            let pos = match rsp.did {
                Some(did) => q.iter().position(|&i| reqs[i].did == Some(did)),
                None => Some(0),
            };
            let Some(pos) = pos else {
                continue;
            };
            let req = &reqs[q[pos]];
            matches += 1;
            if rsp.did.is_some() && rsp.did == req.did {
                did_matches += 1;
            }
            // responsePending keeps the request open for its final response.
            if rsp.nrc != Some(0x78) {
                q.remove(pos);
            }
        }
    }
    (matches, did_matches)
}

fn top_ids<T>(map: &HashMap<u32, Vec<T>>) -> Vec<(u32, usize)> {
    let mut ids: Vec<(u32, usize)> = map.iter().map(|(id, v)| (*id, v.len())).collect();
    ids.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    ids.truncate(MAX_CANDIDATE_IDS);
    ids
}

/// Identifies which CAN IDs carry UDS diagnostics in this trace.
pub fn detect(frames: &[CanFrame]) -> DiagnosticSelection {
    let mut standard_ids = BTreeSet::new();
    for f in frames {
        if diagnostic_id(f.id, f.extended) {
            standard_ids.insert(f.id);
        }
    }
    if !standard_ids.is_empty() {
        return DiagnosticSelection {
            ids: standard_ids,
            client: None,
            server: None,
            method: "standard UDS addressing (18DAxxxx / 7E0-7EF)".into(),
            standard: true,
        };
    }

    // No standard identifiers: infer from UDS services and matched responses.
    let mut requests: HashMap<u32, Vec<RequestEvent>> = HashMap::new();
    let mut responses: HashMap<u32, Vec<ResponseEvent>> = HashMap::new();
    for f in frames {
        let Some(payload) = uds_start(f) else {
            continue;
        };
        let Some(&sid) = payload.first() else {
            continue;
        };
        if sid == 0x7F {
            let Some(&requested) = payload.get(1) else {
                continue;
            };
            if known_request_sid(requested) {
                responses.entry(f.id).or_default().push(ResponseEvent {
                    ts: f.timestamp_us,
                    requested,
                    did: None,
                    nrc: payload.get(2).copied(),
                });
            }
        } else if known_request_sid(sid) {
            let did = did_of(sid, &payload);
            requests.entry(f.id).or_default().push(RequestEvent {
                ts: f.timestamp_us,
                sid,
                did,
            });
        } else if (0x41..=0x7E).contains(&sid) && known_request_sid(sid - 0x40) {
            let requested = sid - 0x40;
            let did = did_of(requested, &payload);
            responses.entry(f.id).or_default().push(ResponseEvent {
                ts: f.timestamp_us,
                requested,
                did,
                nrc: None,
            });
        }
    }

    // Events arrive chronologically with the frames, but sort defensively so
    // request/response pairing does not depend on file ordering details.
    for v in requests.values_mut() {
        v.sort_by_key(|e| e.ts);
    }
    for v in responses.values_mut() {
        v.sort_by_key(|e| e.ts);
    }

    let req_ids = top_ids(&requests);
    let rsp_ids = top_ids(&responses);

    let mut best: Option<(usize, usize, u32, u32)> = None; // matches, did_matches, req, rsp
    for &(req_id, req_n) in &req_ids {
        for &(rsp_id, rsp_n) in &rsp_ids {
            if req_id == rsp_id {
                continue;
            }
            let (matches, did_matches) = score_pair(&requests[&req_id], &responses[&rsp_id]);
            if matches == 0 {
                continue;
            }
            // Both directions must be mostly explained by matched exchanges;
            // random payload bytes on a busy bus fail this by a wide margin.
            let min_side = req_n.min(rsp_n).max(1);
            if matches * 3 < min_side * 2 {
                continue;
            }
            // Generic SID-only evidence needs repetition. A matching DID in a
            // 0x22 -> 0x62 exchange is specific enough to stand on its own.
            if did_matches == 0 && matches < 3 {
                continue;
            }
            if best.is_none_or(|b| (matches, did_matches) > (b.0, b.1)) {
                best = Some((matches, did_matches, req_id, rsp_id));
            }
        }
    }

    if let Some((matches, _, req_id, rsp_id)) = best {
        let ids = BTreeSet::from([req_id, rsp_id]);
        return DiagnosticSelection {
            ids,
            client: Some(req_id),
            server: Some(rsp_id),
            method: format!(
                "inferred UDS request/response correlation ({matches} matched exchange(s))"
            ),
            standard: false,
        };
    }

    DiagnosticSelection {
        ids: BTreeSet::new(),
        client: None,
        server: None,
        method: "no UDS diagnostic traffic detected".into(),
        standard: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(id: u32, ts: u64, data: &[u8]) -> CanFrame {
        CanFrame::new(ts, ts * 1000, id, id > 0x7FF, data.to_vec())
    }

    #[test]
    fn infers_proprietary_pair_and_survives_j1939_lookalikes() {
        let mut frames = vec![
            // J1939 response-like frame, much more frequent than any real exchange.
            frame(0x0CF0045B, 1, &[0x62, 0xF1, 0x90, 0x42]),
            frame(0x0CF0045B, 2, &[0x62, 0xF1, 0x90, 0x43]),
            frame(0x0CF0045B, 3, &[0x62, 0xF1, 0x90, 0x44]),
            // Proprietary diagnostic pair.
            frame(0x123, 10, &[0x03, 0x22, 0xF1, 0x90]),
            frame(0x456, 11, &[0x04, 0x62, 0xF1, 0x90, 0x42]),
        ];
        frames.push(frame(0x123, 12, &[0x03, 0x22, 0xF1, 0x90]));
        frames.push(frame(0x456, 13, &[0x04, 0x62, 0xF1, 0x90, 0x43]));
        let sel = detect(&frames);
        assert_eq!(sel.client, Some(0x123));
        assert_eq!(sel.server, Some(0x456));
        assert!(sel.is_peer(0x123, 0x456));
        assert!(!sel.includes(0x0CF0045B));
    }

    #[test]
    fn standard_addressing_wins() {
        let frames = vec![
            frame(0x18DA5BF1, 1, &[0x03, 0x22, 0xF1, 0x90]),
            frame(0x18DAF15B, 2, &[0x04, 0x62, 0xF1, 0x90, 0x42]),
            frame(0x0CF0045B, 3, &[0x62, 0xF1, 0x90, 0x42]),
        ];
        let sel = detect(&frames);
        assert!(sel.standard);
        assert!(sel.includes(0x18DA5BF1));
        assert!(sel.includes(0x18DAF15B));
        assert!(!sel.includes(0x0CF0045B));
    }

    #[test]
    fn j1939_data_is_not_mistaken_for_uds() {
        // Busy J1939 traffic whose payloads start with ISO-TP-looking single
        // frame PCI bytes and bytes that happen to match UDS service IDs.
        let mut frames = Vec::new();
        let ids = [
            0x0CFF0303u32,
            0x0CF00203,
            0x18FEF100,
            0x0CF00400,
            0x18FEED00,
        ];
        for (round, ts) in (0..500u64).enumerate() {
            let ts = ts * 1000;
            for (i, id) in ids.iter().enumerate() {
                let data = match (round + i) % 5 {
                    0 => &[0x03, 0x38, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00][..],
                    1 => &[0x03, 0x22, 0xF1, 0x90, 0xFF, 0xFF, 0xFF, 0xFF][..],
                    2 => &[0x04, 0x62, 0xF1, 0x90, 0x42, 0x00, 0x00, 0x00][..],
                    3 => &[0x06, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00][..],
                    _ => &[0x02, 0x3E, 0x80, 0x7D, 0x7D, 0x7D, 0x7D, 0x7D][..],
                };
                frames.push(frame(*id, ts + i as u64, data));
            }
        }
        let sel = detect(&frames);
        assert!(
            sel.ids.is_empty(),
            "unexpected UDS ids: {:?} ({})",
            sel.ids,
            sel.method
        );
        assert_eq!(sel.client, None);
    }

    #[test]
    fn response_pending_keeps_request_open_for_final_response() {
        let frames = vec![
            frame(0x101, 1, &[0x02, 0x10, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00]),
            frame(0x102, 2, &[0x03, 0x7F, 0x10, 0x78, 0x00, 0x00, 0x00, 0x00]),
            frame(0x102, 3, &[0x06, 0x50, 0x03, 0x00, 0x32, 0x01, 0xF4, 0x00]),
            frame(0x101, 10, &[0x02, 0x10, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00]),
            frame(0x102, 11, &[0x03, 0x7F, 0x10, 0x78, 0x00, 0x00, 0x00, 0x00]),
            frame(0x102, 12, &[0x06, 0x50, 0x03, 0x00, 0x32, 0x01, 0xF4, 0x00]),
            frame(0x101, 20, &[0x02, 0x10, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00]),
            frame(0x102, 21, &[0x03, 0x7F, 0x10, 0x78, 0x00, 0x00, 0x00, 0x00]),
            frame(0x102, 22, &[0x06, 0x50, 0x03, 0x00, 0x32, 0x01, 0xF4, 0x00]),
        ];
        let sel = detect(&frames);
        assert_eq!(sel.client, Some(0x101));
        assert_eq!(sel.server, Some(0x102));
    }
}
