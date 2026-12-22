//! ISO 15765-2 (ISO-TP) transport layer: reassembly and validation.
//!
//! The frame type is the upper nibble of the first protocol byte:
//! - `0x0_` single frame (SF): lower nibble = payload length
//! - `0x1_` first frame (FF): 12-bit total length over the lower nibble + byte 1
//! - `0x2_` consecutive frame (CF): lower nibble = sequence number (0..=F, wrapping)
//! - `0x3_` flow control (FC): flow status, block size, STmin

use std::collections::HashMap;

use crate::model::CanFrame;

/// ISO-TP frame type (upper nibble of the first protocol byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpFrameType {
    Single,
    First,
    Consecutive,
    FlowControl,
}

impl TpFrameType {
    pub fn from_pci(b: u8) -> Option<Self> {
        match b >> 4 {
            0 => Some(Self::Single),
            1 => Some(Self::First),
            2 => Some(Self::Consecutive),
            3 => Some(Self::FlowControl),
            _ => None,
        }
    }
}

/// Flow status carried by a flow-control frame.
///
/// Flow status is the low nibble of the PCI byte
/// (`0x30` = ContinueToSend, `0x31` = Wait, `0x32` = Overflow), per the
/// ISO 15765-2 frame layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowStatus {
    ContinueToSend,
    Wait,
    Overflow,
    Reserved(u8),
}

/// A recorded flow-control frame.
#[derive(Debug, Clone)]
pub struct FlowControl {
    pub frame: CanFrame,
    pub status: FlowStatus,
    /// Block size: how many consecutive frames the sender may emit per FC (0 = unlimited).
    pub block_size: u8,
    /// Minimum separation between consecutive frames, in microseconds (None = reserved value).
    pub st_min_us: Option<u64>,
}

/// What went wrong (or looks suspicious) with one reassembled message.
#[derive(Debug, Clone)]
pub struct IsoTpIssue {
    pub kind: IsoTpIssueKind,
    /// Trace sequence number of the frame where the issue was detected.
    pub frame_seq: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsoTpIssueKind {
    /// A consecutive frame arrived with an unexpected sequence number.
    SequenceGap,
    /// More payload bytes arrived than the first frame declared.
    LengthMismatch,
    /// The trace ended before the message completed.
    IncompleteAtEof,
    /// No flow control was seen from the receiver after a first frame.
    MissingFlowControl,
    /// A consecutive frame arrived without an open first frame.
    OrphanConsecutive,
    /// A new first frame started while the previous message was still incomplete.
    SupersededByNewFrame,
    /// Single frame declared more bytes than the frame carries.
    InvalidSingleFrameLength,
    /// A frame was too short to carry its protocol information.
    MalformedFrame,
    /// The receiver signalled overflow.
    FlowControlOverflow,
}

/// A reassembled ISO-TP message: one complete UDS request or response at
/// transport level.
#[derive(Debug, Clone)]
pub struct IsoTpMessage {
    /// CAN identifier of the sender.
    pub sender_id: u32,
    /// True if the message was carried by a single frame.
    pub single_frame: bool,
    /// The SF/FF frame that started the message.
    pub start: CanFrame,
    /// All frames belonging to this message (SF/FF + CFs in order; FCs excluded).
    pub frames: Vec<CanFrame>,
    /// Reassembled payload (protocol bytes excluded).
    pub payload: Vec<u8>,
    /// Length declared by the SF/FF protocol control information.
    pub declared_len: usize,
    /// True if exactly `declared_len` payload bytes were received.
    pub complete: bool,
    /// A flow control from the receiver was seen for this message.
    pub flow_control_seen: bool,
    pub issues: Vec<IsoTpIssue>,
}

/// Result of reassembling a whole trace.
#[derive(Debug, Default)]
pub struct Reassembled {
    /// Reassembled messages, ordered by the sequence number of their first frame.
    pub messages: Vec<IsoTpMessage>,
    /// All flow-control frames, in trace order.
    pub flow_controls: Vec<FlowControl>,
    /// Issues not tied to a specific message (e.g. orphan consecutive frames).
    pub issues: Vec<IsoTpIssue>,
}

struct TxState {
    declared_len: usize,
    payload: Vec<u8>,
    expected_seq: u8,
    start: CanFrame,
    frames: Vec<CanFrame>,
    fc_seen: bool,
    issues: Vec<IsoTpIssue>,
    /// Creation order, used to pick the right open message for an FC.
    order: u64,
}

fn finalize(mut st: TxState, unresolved: bool) -> IsoTpMessage {
    let mut issues = std::mem::take(&mut st.issues);
    let mut payload = std::mem::take(&mut st.payload);
    if payload.len() > st.declared_len {
        payload.truncate(st.declared_len);
        issues.push(IsoTpIssue {
            kind: IsoTpIssueKind::LengthMismatch,
            frame_seq: st.start.seq,
            detail: "received more payload bytes than declared".into(),
        });
    }
    let complete = payload.len() == st.declared_len;
    if unresolved && !complete {
        issues.push(IsoTpIssue {
            kind: IsoTpIssueKind::IncompleteAtEof,
            frame_seq: st.start.seq,
            detail: format!(
                "only {} of {} declared payload bytes received",
                payload.len(),
                st.declared_len
            ),
        });
    }
    if !st.fc_seen {
        issues.push(IsoTpIssue {
            kind: IsoTpIssueKind::MissingFlowControl,
            frame_seq: st.start.seq,
            detail: "no flow control from the receiver after the first frame".into(),
        });
    }
    IsoTpMessage {
        sender_id: st.start.id,
        single_frame: false,
        start: st.start,
        frames: st.frames,
        payload,
        declared_len: st.declared_len,
        complete,
        flow_control_seen: st.fc_seen,
        issues,
    }
}

/// Reassembles ISO-TP segments from a stream of CAN frames.
pub fn reassemble(frames: &[CanFrame]) -> Reassembled {
    reassemble_iter(frames.iter())
}

pub fn reassemble_iter<'a>(frames: impl IntoIterator<Item = &'a CanFrame>) -> Reassembled {
    let mut out = Reassembled::default();
    let mut tx: HashMap<(Option<u8>, u32), TxState> = HashMap::new();
    let mut order: u64 = 0;

    for frame in frames {
        let key = (frame.channel, frame.id);
        let Some(&b0) = frame.data.first() else {
            out.issues.push(IsoTpIssue {
                kind: IsoTpIssueKind::MalformedFrame,
                frame_seq: frame.seq,
                detail: "frame with empty payload".into(),
            });
            continue;
        };
        let Some(ftype) = TpFrameType::from_pci(b0) else {
            continue;
        };

        match ftype {
            TpFrameType::Single => {
                let declared = (b0 & 0x0F) as usize;
                let avail = frame.data.len() - 1;
                let mut issues = Vec::new();
                let take = declared.min(avail);
                let payload = frame.data[1..1 + take].to_vec();
                if declared > avail {
                    issues.push(IsoTpIssue {
                        kind: IsoTpIssueKind::InvalidSingleFrameLength,
                        frame_seq: frame.seq,
                        detail: format!(
                            "declared {declared} payload bytes but only {avail} available"
                        ),
                    });
                }
                let complete = payload.len() == declared;
                out.messages.push(IsoTpMessage {
                    sender_id: frame.id,
                    single_frame: true,
                    start: frame.clone(),
                    frames: vec![frame.clone()],
                    payload,
                    declared_len: declared,
                    complete,
                    flow_control_seen: true,
                    issues,
                });
            }

            TpFrameType::First => {
                if frame.data.len() < 2 {
                    out.issues.push(IsoTpIssue {
                        kind: IsoTpIssueKind::MalformedFrame,
                        frame_seq: frame.seq,
                        detail: "first frame shorter than 2 bytes".into(),
                    });
                    continue;
                }
                let declared = (((b0 & 0x0F) as usize) << 8) | frame.data[1] as usize;

                // Supersede any incomplete message from this sender.
                if let Some(old) = tx.remove(&key) {
                    let mut msg = finalize(old, true);
                    msg.issues.push(IsoTpIssue {
                        kind: IsoTpIssueKind::SupersededByNewFrame,
                        frame_seq: frame.seq,
                        detail: "a new first frame arrived before this message completed".into(),
                    });
                    out.messages.push(msg);
                }

                let st = TxState {
                    declared_len: declared,
                    payload: frame.data[2..].to_vec(),
                    expected_seq: 1,
                    start: frame.clone(),
                    frames: vec![frame.clone()],
                    fc_seen: false,
                    issues: Vec::new(),
                    order,
                };
                order += 1;
                if st.payload.len() >= declared {
                    // whole message fit into the first frame (declared <= 6)
                    out.messages.push(finalize(st, false));
                } else {
                    tx.insert(key, st);
                }
            }

            TpFrameType::Consecutive => {
                let seq = (b0 & 0x0F) as u8;
                match tx.get_mut(&key) {
                    None => out.issues.push(IsoTpIssue {
                        kind: IsoTpIssueKind::OrphanConsecutive,
                        frame_seq: frame.seq,
                        detail: format!(
                            "consecutive frame (seq {seq}) with no open first frame from 0x{:08X}",
                            frame.id
                        ),
                    }),
                    Some(st) => {
                        if seq != st.expected_seq {
                            st.issues.push(IsoTpIssue {
                                kind: IsoTpIssueKind::SequenceGap,
                                frame_seq: frame.seq,
                                detail: format!(
                                    "expected sequence {x}, got {seq}",
                                    x = st.expected_seq
                                ),
                            });
                        }
                        st.frames.push(frame.clone());
                        let remaining = st.declared_len.saturating_sub(st.payload.len());
                        let take = remaining.min(frame.data.len() - 1);
                        if take > 0 {
                            st.payload.extend_from_slice(&frame.data[1..1 + take]);
                        }
                        st.expected_seq = (seq + 1) & 0x0F;
                        if st.payload.len() >= st.declared_len {
                            let st = tx.remove(&key).unwrap();
                            out.messages.push(finalize(st, false));
                        }
                    }
                }
            }

            TpFrameType::FlowControl => {
                let status = match b0 & 0x0F {
                    0 => FlowStatus::ContinueToSend,
                    1 => FlowStatus::Wait,
                    2 => FlowStatus::Overflow,
                    r => FlowStatus::Reserved(r),
                };
                let block_size = frame.data.get(1).copied().unwrap_or(0);
                let st_min_us = match frame.data.get(2).copied() {
                    Some(0x00..=0x7F) => Some(frame.data[2] as u64 * 1_000),
                    Some(0xF1..=0xF9) => Some((frame.data[2] as u64 - 0xF0) * 100),
                    _ => None,
                };
                out.flow_controls.push(FlowControl {
                    frame: frame.clone(),
                    status,
                    block_size,
                    st_min_us,
                });

                // Attach to the most recently started open message from a peer.
                if let Some((_, target)) = tx
                    .iter_mut()
                    .filter(|((channel, id), _)| {
                        *channel == frame.channel && crate::uds::addressing::peers(*id, frame.id)
                    })
                    .max_by_key(|(_, st)| st.order)
                {
                    target.fc_seen = true;
                    if status == FlowStatus::Overflow {
                        target.issues.push(IsoTpIssue {
                            kind: IsoTpIssueKind::FlowControlOverflow,
                            frame_seq: frame.seq,
                            detail: "receiver signalled overflow".into(),
                        });
                    }
                }
            }
        }
    }

    // Flush messages left incomplete at end of trace.
    for (_, st) in tx.into_iter() {
        out.messages.push(finalize(st, true));
    }

    out.messages.sort_by_key(|m| m.start.seq);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(id: u32, seq: u64, ts: u64, data: &[u8]) -> CanFrame {
        CanFrame::new(seq, ts, id, true, data.to_vec())
    }

    const T: u32 = 0x18DA5BF1; // tester
    const E: u32 = 0x18DAF15B; // ECU

    fn sf(id: u32, seq: u64, payload: &[u8]) -> CanFrame {
        let mut data = vec![(payload.len() as u8) & 0x0F];
        data.extend_from_slice(payload);
        while data.len() < 8 {
            data.push(0x55);
        }
        frame(id, seq, seq * 1000, &data)
    }

    fn ff(id: u32, seq: u64, declared: usize, first_payload: &[u8]) -> CanFrame {
        let mut data = vec![
            0x10 | ((declared >> 8) as u8 & 0x0F),
            (declared & 0xFF) as u8,
        ];
        data.extend_from_slice(&first_payload[..6.min(first_payload.len())]);
        while data.len() < 8 {
            data.push(0x55);
        }
        frame(id, seq, seq * 1000, &data)
    }

    fn cf(id: u32, seq: u64, seq_num: u8, payload: &[u8]) -> CanFrame {
        let mut data = vec![0x20 | (seq_num & 0x0F)];
        data.extend_from_slice(payload);
        while data.len() < 8 {
            data.push(0x55);
        }
        frame(id, seq, seq * 1000, &data)
    }

    fn fc(id: u32, seq: u64) -> CanFrame {
        frame(
            id,
            seq,
            seq * 1000,
            &[0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        )
    }

    #[test]
    fn single_frame_reassembly() {
        let frames = vec![sf(T, 1, &[0x22, 0xF1, 0x90])];
        let out = reassemble(&frames);
        assert_eq!(out.messages.len(), 1);
        let m = &out.messages[0];
        assert!(m.single_frame);
        assert!(m.complete);
        assert_eq!(m.payload, vec![0x22, 0xF1, 0x90]);
        assert!(m.issues.is_empty());
        assert!(m.flow_control_seen);
    }

    #[test]
    fn ff_with_cfs_and_fc() {
        // declared 20 bytes: FF carries 6, then CF seq 1 (7 bytes), CF seq 2 (7 bytes)
        let frames = vec![
            ff(T, 1, 20, &[0x36, 0x01, 0xAA, 0xBB, 0xCC, 0xDD]),
            fc(E, 2),
            cf(T, 3, 1, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]),
            cf(T, 4, 2, &[0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0xEE]),
        ];
        let out = reassemble(&frames);
        assert_eq!(out.messages.len(), 1);
        let m = &out.messages[0];
        assert!(m.complete);
        assert_eq!(m.payload.len(), 20);
        assert_eq!(m.payload[0], 0x36);
        assert_eq!(m.payload[19], 0xEE);
        assert!(m.flow_control_seen);
        assert!(m.issues.is_empty());
        assert_eq!(out.flow_controls.len(), 1);
        assert_eq!(out.flow_controls[0].status, FlowStatus::ContinueToSend);
    }

    #[test]
    fn sequence_number_wraps() {
        // declared = 6 + 7*16 = 118 -> CF seq 1..=F then 0
        let declared = 6 + 7 * 16;
        let mut frames = vec![ff(T, 1, declared, &[0x36, 0x00, 1, 2, 3, 4])];
        frames.push(fc(E, 2));
        for i in 0..16u8 {
            let mut payload = [0u8; 7];
            payload[0] = i;
            frames.push(cf(T, 3 + i as u64, i + 1, &payload));
        }
        let out = reassemble(&frames);
        assert_eq!(out.messages.len(), 1);
        assert!(out.messages[0].complete);
        assert!(out.messages[0].issues.is_empty());
        assert_eq!(out.messages[0].payload.len(), declared);
    }

    #[test]
    fn missing_flow_control_flagged() {
        let frames = vec![
            ff(T, 1, 13, &[0x22, 0xF1, 0x90, 1, 2, 3]),
            cf(T, 2, 1, &[4, 5, 6, 7, 8, 9, 10]),
        ];
        let out = reassemble(&frames);
        assert_eq!(out.messages.len(), 1);
        assert!(out.messages[0].complete);
        assert!(out.messages[0]
            .issues
            .iter()
            .any(|i| i.kind == IsoTpIssueKind::MissingFlowControl));
    }

    #[test]
    fn sequence_gap_flagged() {
        let frames = vec![
            ff(T, 1, 27, &[0x36, 0x01, 1, 2, 3, 4]),
            fc(E, 2),
            cf(T, 3, 1, &[5, 5, 5, 5, 5, 5, 5]),
            cf(T, 4, 3, &[6, 6, 6, 6, 6, 6, 6]), // skipped seq 2
        ];
        let out = reassemble(&frames);
        assert!(out.messages[0]
            .issues
            .iter()
            .any(|i| i.kind == IsoTpIssueKind::SequenceGap));
    }

    #[test]
    fn orphan_consecutive_flagged() {
        let frames = vec![cf(T, 1, 1, &[1, 2, 3, 4, 5, 6, 7])];
        let out = reassemble(&frames);
        assert!(out.messages.is_empty());
        assert!(out
            .issues
            .iter()
            .any(|i| i.kind == IsoTpIssueKind::OrphanConsecutive));
    }

    #[test]
    fn incomplete_at_eof_flagged() {
        let frames = vec![ff(T, 1, 100, &[0x36, 0x01, 1, 2, 3, 4])];
        let out = reassemble(&frames);
        assert_eq!(out.messages.len(), 1);
        let m = &out.messages[0];
        assert!(!m.complete);
        assert!(m
            .issues
            .iter()
            .any(|i| i.kind == IsoTpIssueKind::IncompleteAtEof));
        assert!(m
            .issues
            .iter()
            .any(|i| i.kind == IsoTpIssueKind::MissingFlowControl));
    }

    #[test]
    fn superseded_message_flagged() {
        let frames = vec![
            ff(T, 1, 100, &[0x36, 0x01, 1, 2, 3, 4]),
            ff(T, 2, 6, &[0x36, 0x02, 9, 9, 9, 9]),
        ];
        let out = reassemble(&frames);
        assert_eq!(out.messages.len(), 2);
        // the superseded (incomplete) one comes first by start seq
        assert!(out.messages[0]
            .issues
            .iter()
            .any(|i| i.kind == IsoTpIssueKind::SupersededByNewFrame));
        assert!(out.messages[1].complete);
    }

    #[test]
    fn malformed_single_frame_length() {
        // SF declaring 8 bytes but only 7 available
        let f = frame(T, 1, 0, &[0x08, 1, 2, 3, 4, 5, 6, 7]);
        let out = reassemble(&[f]);
        assert!(out.messages[0]
            .issues
            .iter()
            .any(|i| i.kind == IsoTpIssueKind::InvalidSingleFrameLength));
    }

    #[test]
    fn messages_sorted_by_start() {
        // ECU multi-frame response interleaved after tester SF
        let frames = vec![
            sf(T, 1, &[0x22, 0x22, 0xA7]),
            ff(E, 2, 11, &[0x62, 0x22, 0xA7, 0x43, 0x4D, 0x32]),
            fc(T, 3),
            cf(E, 4, 1, &[0x34, 0x35, 0x30, 0x4B, 0x00, 0x00, 0x00]),
        ];
        let out = reassemble(&frames);
        assert_eq!(out.messages.len(), 2);
        assert_eq!(out.messages[0].sender_id, T);
        assert_eq!(out.messages[1].sender_id, E);
        assert!(out.messages[1].complete);
        assert_eq!(
            out.messages[1].payload,
            vec![0x62, 0x22, 0xA7, 0x43, 0x4D, 0x32, 0x34, 0x35, 0x30, 0x4B, 0x00]
        );
    }
}
