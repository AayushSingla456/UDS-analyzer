//! Per-service parameter decoding (ISO 14229-1).

/// Decoded parameters of a UDS service (request or response).
#[derive(Debug, Clone)]
pub enum DecodedService {
    SessionControl(SessionDecode),
    EcuReset(EcuResetDecode),
    ClearDiagnosticInformation(ClearDtcDecode),
    ReadDtcInformation(ReadDtcDecode),
    ReadDataByIdentifier(RdbiDecode),
    WriteDataByIdentifier(WdbiDecode),
    SecurityAccess(SecurityAccessDecode),
    RoutineControl(RoutineDecode),
    RequestDownload(DownloadDecode),
    TransferData(TransferDecode),
    RequestTransferExit(TransferExitDecode),
    TesterPresent(TesterPresentDecode),
    /// Any service without a specialized decoder; raw parameters retained.
    Other(OtherDecode),
}

#[derive(Debug, Clone, Default)]
pub struct SessionDecode {
    /// Request: requested session type. Response: echoed session type.
    pub session: Option<u8>,
    /// Response only: P2 server maximum timeout in milliseconds.
    pub p2_max_ms: Option<u16>,
    /// Response only: P2* server maximum timeout (raw 16-bit value; the unit
    /// is milliseconds by default and can be overridden to 100 ms units via
    /// the trace database).
    pub p2_star_raw: Option<u16>,
}

#[derive(Debug, Clone, Default)]
pub struct EcuResetDecode {
    pub mode: Option<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct ClearDtcDecode {
    /// groupOfDTC (0xFFFFFF = all DTCs in all groups).
    pub group_of_dtc: Option<[u8; 3]>,
}

#[derive(Debug, Clone, Default)]
pub struct ReadDtcDecode {
    pub sub_function: Option<u8>,
    /// Request (sub 0x02): DTC status mask.
    pub status_mask: Option<u8>,
    /// Response (sub 0x02): DTCStatusAvailabilityMask, if present.
    pub status_availability_mask: Option<u8>,
    /// Response: decoded 3-byte DTCs packed as 0xSSSSSS.
    pub dtcs: Vec<u32>,
    /// Response: status byte per DTC (same index as `dtcs`).
    pub dtc_statuses: Vec<u8>,
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct RdbiDecode {
    pub did: Option<u16>,
    /// Response: data record following the DID.
    pub value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct WdbiDecode {
    pub did: Option<u16>,
    /// Request: data record following the DID.
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct SecurityAccessDecode {
    pub sub_function: Option<u8>,
    /// Response to an odd (seed) sub-function.
    pub seed: Option<Vec<u8>>,
    /// Payload of an even (key) request following the sub-function.
    pub key: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct RoutineDecode {
    pub sub_function: Option<u8>,
    pub routine_id: Option<u16>,
    /// Request: option record following the routine identifier.
    pub options: Option<Vec<u8>>,
    /// Response: routine status record following the routine identifier.
    pub status_record: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct DownloadDecode {
    /// Request: dataFormatIdentifier.
    pub data_format_identifier: Option<u8>,
    /// Request: addressAndLengthFormatIdentifier.
    pub address_and_length_format: Option<u8>,
    /// Request: memory address, decoded per the format identifier.
    pub address: Option<u64>,
    /// Request: memory size, decoded per the format identifier.
    pub size: Option<u64>,
    /// Response: lengthFormatIdentifier.
    pub length_format_identifier: Option<u8>,
    /// Response: maxNumberOfBlockLength.
    pub max_number_of_block_length: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct TransferDecode {
    /// blockSequenceCounter (wraps 0x00..=0xFF).
    pub block_sequence_counter: Option<u8>,
    /// Request: transfer data following the counter.
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct TransferExitDecode {
    /// Optional transfer request parameter bytes.
    pub params: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct TesterPresentDecode {
    /// suppressPosRspMsgIndicationBit (bit 0 of the sub-function).
    pub suppress_response: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct OtherDecode {
    pub raw: Vec<u8>,
}

fn be_u16(b: &[u8]) -> Option<u16> {
    match b {
        [hi, lo, ..] => Some(u16::from_be_bytes([*hi, *lo])),
        _ => None,
    }
}

fn be_u64(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    let mut v: u64 = 0;
    for &x in b {
        v = (v << 8) | x as u64;
    }
    Some(v)
}

/// Decodes a service *request*. `params` is the payload after the SID.
pub fn decode_request(sid: u8, params: &[u8]) -> Option<DecodedService> {
    Some(match sid {
        0x10 => DecodedService::SessionControl(SessionDecode {
            session: params.first().copied(),
            ..Default::default()
        }),
        0x11 => DecodedService::EcuReset(EcuResetDecode {
            mode: params.first().copied(),
        }),
        0x14 => DecodedService::ClearDiagnosticInformation(ClearDtcDecode {
            group_of_dtc: (params.len() >= 3)
                .then(|| [params[0], params[1], params[2]]),
        }),
        0x19 => {
            let sub = params.first().copied();
            let status_mask = if sub == Some(0x02) {
                params.get(1).copied()
            } else {
                None
            };
            DecodedService::ReadDtcInformation(ReadDtcDecode {
                sub_function: sub,
                status_mask,
                ..Default::default()
            })
        }
        0x22 => DecodedService::ReadDataByIdentifier(RdbiDecode {
            did: be_u16(params),
            value: None,
        }),
        0x2E => DecodedService::WriteDataByIdentifier(WdbiDecode {
            did: be_u16(params),
            data: (params.len() > 2).then(|| params[2..].to_vec()),
        }),
        0x27 => DecodedService::SecurityAccess(SecurityAccessDecode {
            sub_function: params.first().copied(),
            seed: None,
            key: (params.len() > 1).then(|| params[1..].to_vec()),
        }),
        0x31 => DecodedService::RoutineControl(RoutineDecode {
            sub_function: params.first().copied(),
            routine_id: params.get(1..3).and_then(be_u16),
            options: (params.len() > 3).then(|| params[3..].to_vec()),
            status_record: None,
        }),
        0x34 => {
            let dfi = params.first().copied();
            let aalfi = params.get(1).copied();
            let (address, size) = match aalfi {
                Some(a) => {
                    let addr_len = (a >> 4) as usize;
                    let size_len = (a & 0x0F) as usize;
                    let addr = params.get(2..2 + addr_len).and_then(be_u64);
                    let size = params
                        .get(2 + addr_len..2 + addr_len + size_len)
                        .and_then(be_u64);
                    (addr, size)
                }
                None => (None, None),
            };
            DecodedService::RequestDownload(DownloadDecode {
                data_format_identifier: dfi,
                address_and_length_format: aalfi,
                address,
                size,
                ..Default::default()
            })
        }
        0x36 => DecodedService::TransferData(TransferDecode {
            block_sequence_counter: params.first().copied(),
            data: (params.len() > 1).then(|| params[1..].to_vec()),
        }),
        0x37 => DecodedService::RequestTransferExit(TransferExitDecode {
            params: (!params.is_empty()).then(|| params.to_vec()),
        }),
        0x3E => DecodedService::TesterPresent(TesterPresentDecode {
            suppress_response: params.first().map(|b| b & 0x01 == 1),
        }),
        _ => DecodedService::Other(OtherDecode {
            raw: params.to_vec(),
        }),
    })
}

/// Decodes a positive service *response*. `params` is the payload after the
/// response SID.
pub fn decode_response(sid: u8, params: &[u8]) -> Option<DecodedService> {
    Some(match sid {
        0x50 => DecodedService::SessionControl(SessionDecode {
            session: params.first().copied(),
            p2_max_ms: params.get(1..3).and_then(be_u16),
            p2_star_raw: params.get(3..5).and_then(be_u16),
        }),
        0x51 => DecodedService::EcuReset(EcuResetDecode {
            mode: params.first().copied(),
        }),
        0x54 => DecodedService::ClearDiagnosticInformation(ClearDtcDecode::default()),
        0x59 => {
            let sub = params.first().copied();
            let mut dtcs = Vec::new();
            let mut statuses = Vec::new();
            if sub == Some(0x02) {
                // records of [DTC 3 bytes][status 1 byte]
                let mut i = 1;
                while i + 4 <= params.len() {
                    dtcs.push(
                        ((params[i] as u32) << 16)
                            | ((params[i + 1] as u32) << 8)
                            | params[i + 2] as u32,
                    );
                    statuses.push(params[i + 3]);
                    i += 4;
                }
            }
            DecodedService::ReadDtcInformation(ReadDtcDecode {
                sub_function: sub,
                status_mask: None,
                status_availability_mask: None,
                dtcs,
                dtc_statuses: statuses,
                raw: params.to_vec(),
            })
        }
        0x62 => DecodedService::ReadDataByIdentifier(RdbiDecode {
            did: be_u16(params),
            value: (params.len() > 2).then(|| params[2..].to_vec()),
        }),
        0x6E => DecodedService::WriteDataByIdentifier(WdbiDecode::default()),
        0x67 => {
            let sub = params.first().copied();
            let is_seed = sub.is_some_and(|s| s % 2 == 1);
            DecodedService::SecurityAccess(SecurityAccessDecode {
                sub_function: sub,
                seed: (is_seed && params.len() > 1).then(|| params[1..].to_vec()),
                key: None,
            })
        }
        0x71 => DecodedService::RoutineControl(RoutineDecode {
            sub_function: params.first().copied(),
            routine_id: params.get(1..3).and_then(be_u16),
            options: None,
            status_record: (params.len() > 3).then(|| params[3..].to_vec()),
        }),
        0x74 => {
            let lfi = params.first().copied();
            // lengthFormatIdentifier: number of maxNumberOfBlockLength bytes in
            // the high nibble; tolerate nibble-swapped encodings (low nibble).
            let n = lfi.map(|l| {
                let hi = l >> 4;
                if hi != 0 {
                    hi as usize
                } else {
                    (l & 0x0F) as usize
                }
            });
            let max_block = match (lfi, n) {
                (Some(_), Some(n)) if (1..=4).contains(&n) => {
                    params.get(1..1 + n).and_then(be_u64)
                }
                _ => None,
            };
            DecodedService::RequestDownload(DownloadDecode {
                data_format_identifier: None,
                address_and_length_format: None,
                address: None,
                size: None,
                length_format_identifier: lfi,
                max_number_of_block_length: max_block,
            })
        }
        0x76 => DecodedService::TransferData(TransferDecode {
            block_sequence_counter: params.first().copied(),
            data: None,
        }),
        0x77 => DecodedService::RequestTransferExit(TransferExitDecode {
            params: (!params.is_empty()).then(|| params.to_vec()),
        }),
        0x7E => DecodedService::TesterPresent(TesterPresentDecode {
            suppress_response: params.first().map(|b| b & 0x01 == 1),
        }),
        _ => DecodedService::Other(OtherDecode {
            raw: params.to_vec(),
        }),
    })
}