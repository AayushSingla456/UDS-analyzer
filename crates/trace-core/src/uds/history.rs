//! Every observed ReadDataByIdentifier exchange, preserving repetitions and evidence.
use super::{Exchange, MessageKind, UdsMessage};
use crate::{
    analysis::{hex_bytes, interpret_value},
    db::DidValueType,
    TraceDb,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct MessageEvidence {
    pub timestamp_us: u64,
    pub can_id: String,
    pub channel: Option<u8>,
    pub frame_counters: Vec<u64>,
    pub source_lines: Vec<Option<usize>>,
    pub payload_hex: String,
    pub complete: bool,
}

impl From<&UdsMessage> for MessageEvidence {
    fn from(m: &UdsMessage) -> Self {
        Self {
            timestamp_us: m.start_us(),
            can_id: format!("0x{:08X}", m.tp.sender_id),
            channel: m.tp.start.channel,
            frame_counters: m.tp.frames.iter().map(|f| f.seq).collect(),
            source_lines: m.tp.frames.iter().map(|f| f.source_line).collect(),
            payload_hex: hex_bytes(&m.tp.payload),
            complete: m.tp.complete,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DidOccurrence {
    pub order: usize,
    pub response_order: Option<usize>,
    pub exchange_index: usize,
    pub dids: Vec<String>,
    pub names: Vec<String>,
    pub request: Option<MessageEvidence>,
    pub response: Option<MessageEvidence>,
    pub pending: Vec<MessageEvidence>,
    pub elapsed_us: Option<u64>,
    pub result: String,
    pub value_hex: Option<String>,
    pub interpretation: Option<String>,
}

pub fn build(exchanges: &[Exchange], db: Option<&TraceDb>) -> Vec<DidOccurrence> {
    let mut out = Vec::new();
    for (index, ex) in exchanges.iter().enumerate() {
        if !ex
            .request
            .as_ref()
            .or(ex.response.as_ref())
            .is_some_and(|m| m.requested_sid == Some(0x22))
        {
            continue;
        }
        let ids: Vec<u16> = if let Some(req) = &ex.request {
            req.tp.payload[1..]
                .chunks_exact(2)
                .map(|p| u16::from_be_bytes([p[0], p[1]]))
                .collect()
        } else {
            ex.response
                .as_ref()
                .filter(|r| r.sid == 0x62)
                .and_then(|r| r.tp.payload.get(1..3))
                .map(|p| vec![u16::from_be_bytes([p[0], p[1]])])
                .unwrap_or_default()
        };
        let mut value_hex = None;
        let mut interpretation = None;
        let result = match &ex.response {
            Some(r) if !r.tp.complete => "Incomplete response".into(),
            Some(r) if r.kind == MessageKind::NegativeResponse => format!(
                "NRC 0x{:02X}: {}",
                r.nrc.unwrap_or(0),
                r.nrc_name().unwrap_or_default()
            ),
            Some(r) => {
                if ids.len() == 1 && r.tp.payload.len() >= 3 {
                    let value = r.tp.payload[3..].to_vec();
                    value_hex = Some(hex_bytes(&value));
                    let entry = db.and_then(|d| d.did(ids[0]));
                    let typ = entry.map(|e| e.value_type).unwrap_or(DidValueType::Raw);
                    let (ascii, number) = interpret_value(Some(&value), typ);
                    interpretation = ascii.or(number.map(|v| v.to_string())).map(|v| {
                        let unit = entry.and_then(|e| e.unit.as_deref()).unwrap_or("");
                        format!(
                            "{}{}{}",
                            if typ == DidValueType::Auto {
                                "Tentative: "
                            } else {
                                ""
                            },
                            v,
                            if unit.is_empty() {
                                String::new()
                            } else {
                                format!(" {unit}")
                            }
                        )
                    });
                } else if ids.len() > 1 {
                    interpretation = Some("Multi-DID response: raw payload retained; record layouts required to split values".into());
                }
                if ex.request.is_none() {
                    "Unpaired positive response".into()
                } else {
                    "Positive response".into()
                }
            }
            None if !ex.pending.is_empty() => "Pending; no final response captured".into(),
            None => "No response captured".into(),
        };
        out.push(DidOccurrence {
            order: 0,
            response_order: None,
            exchange_index: index,
            dids: ids.iter().map(|d| format!("0x{d:04X}")).collect(),
            names: ids
                .iter()
                .map(|id| {
                    db.and_then(|d| d.did(*id))
                        .and_then(|d| d.name.clone())
                        .unwrap_or_default()
                })
                .collect(),
            request: ex.request.as_ref().map(Into::into),
            response: ex.response.as_ref().map(Into::into),
            pending: ex.pending.iter().map(Into::into).collect(),
            elapsed_us: ex.final_response_delta_us(),
            result,
            value_hex,
            interpretation,
        });
    }
    out.sort_by_key(|r| {
        r.request
            .as_ref()
            .or(r.response.as_ref())
            .map(|m| m.timestamp_us)
    });
    for (i, r) in out.iter_mut().enumerate() {
        r.order = i + 1;
    }
    let mut responses: Vec<_> = out
        .iter()
        .enumerate()
        .filter_map(|(i, r)| r.response.as_ref().map(|m| (m.timestamp_us, i)))
        .collect();
    responses.sort();
    for (rank, (_, i)) in responses.into_iter().enumerate() {
        out[i].response_order = Some(rank + 1);
    }
    out
}
