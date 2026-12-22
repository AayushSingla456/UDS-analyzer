//! Static name tables from ISO 14229-1 (SIDs, NRCs, sub-functions).
//!
//! Entries are included only where the standard's naming is unambiguous;
//! anything else falls back to a generic description instead of a guess.

/// Service name for a request SID (ISO 14229-1).
pub fn sid_name(sid: u8) -> Option<&'static str> {
    Some(match sid {
        0x10 => "DiagnosticSessionControl",
        0x11 => "ECUReset",
        0x14 => "ClearDiagnosticInformation",
        0x19 => "ReadDTCInformation",
        0x22 => "ReadDataByIdentifier",
        0x23 => "ReadMemoryByAddress",
        0x24 => "ReadScalingDataByDataIdentifier",
        0x27 => "SecurityAccess",
        0x28 => "CommunicationControl",
        0x29 => "Authentication",
        0x2A => "ReadDataByPeriodicIdentifier",
        0x2C => "DynamicallyDefineDataIdentifier",
        0x2E => "WriteDataByIdentifier",
        0x2F => "InputOutputControlByIdentifier",
        0x31 => "RoutineControl",
        0x34 => "RequestDownload",
        0x35 => "RequestUpload",
        0x36 => "TransferData",
        0x37 => "RequestTransferExit",
        0x38 => "RequestFileTransfer",
        0x3D => "WriteMemoryByAddress",
        0x3E => "TesterPresent",
        0x83 => "AccessTimingParameter",
        0x85 => "ControlDTCSetting",
        0x86 => "ResponseOnEvent",
        0x87 => "LinkControl",
        _ => return None,
    })
}

/// Human-readable name for any SID byte seen on the bus (requests, positive
/// responses and the negative-response SID).
pub fn describe_sid(sid: u8) -> String {
    if sid == 0x7F {
        return "NegativeResponse".into();
    }
    if let Some(name) = sid_name(sid) {
        return name.into();
    }
    // Positive response: request SID + 0x40
    if (0x40..=0x7E).contains(&sid) || (0xC0..=0xCF).contains(&sid) {
        if let Some(name) = sid_name(sid.wrapping_sub(0x40)) {
            return format!("{name} (response)");
        }
    }
    format!("Unknown service 0x{sid:02X}")
}

/// Negative response codes (ISO 14229-1 Annex A).
pub fn nrc_name(nrc: u8) -> Option<&'static str> {
    Some(match nrc {
        0x10 => "generalReject",
        0x11 => "serviceNotSupported",
        0x12 => "subFunctionNotSupported",
        0x13 => "incorrectMessageLengthOrInvalidFormat",
        0x14 => "responseTooLong",
        0x21 => "busyRepeatRequest",
        0x22 => "conditionsNotCorrect",
        0x24 => "requestSequenceError",
        0x25 => "noResponseFromSubnetComponent",
        0x26 => "failurePreventsExecutionOfRequestedAction",
        0x31 => "requestOutOfRange",
        0x33 => "securityAccessDenied",
        0x35 => "invalidKey",
        0x36 => "exceededNumberOfAttempts",
        0x37 => "requiredTimeDelayNotExpired",
        0x70 => "uploadDownloadNotAccepted",
        0x71 => "transferDataSuspended",
        0x72 => "generalProgrammingFailure",
        0x73 => "wrongBlockSequenceCounter",
        0x78 => "requestCorrectlyReceivedResponsePending",
        0x7E => "subFunctionNotSupportedInActiveSession",
        0x7F => "serviceNotSupportedInActiveSession",
        0x81 => "rpmTooHigh",
        0x82 => "rpmTooLow",
        0x83 => "engineIsShuttingDown",
        0x84 => "engineIsNotRunning",
        0x85 => "engineRunTimeTooHigh",
        _ => return None,
    })
}

/// Diagnostic session types (DiagnosticSessionControl).
pub fn session_name(sub: u8) -> &'static str {
    match sub {
        0x01 => "default",
        0x02 => "programming",
        0x03 => "extended",
        0x04 => "safety",
        0x05..=0x3F => "vehicle-manufacturer specific",
        0x40..=0x5F => "system-supplier specific",
        _ => "reserved",
    }
}

/// ECUReset modes.
pub fn ecu_reset_name(sub: u8) -> &'static str {
    match sub {
        0x01 => "hardReset",
        0x02 => "keyOnOffReset",
        _ => "reserved / vehicle-manufacturer specific",
    }
}

/// SecurityAccess sub-function description. Odd sub-functions request a seed,
/// even sub-functions send the key; levels pair as (1,2), (3,4), (5,6), ...
pub fn security_sub_name(sub: u8) -> String {
    if sub == 0 {
        return "reserved".into();
    }
    let level = sub.div_ceil(2);
    if sub % 2 == 1 {
        format!("requestSeed (level {level})")
    } else {
        format!("sendKey (level {level})")
    }
}

/// RoutineControl sub-functions.
pub fn routine_sub_name(sub: u8) -> &'static str {
    match sub {
        0x01 => "startRoutine",
        0x02 => "stopRoutine",
        0x03 => "requestRoutineResults",
        _ => "reserved",
    }
}

/// ReadDTCInformation sub-functions. Only entries with unambiguous standard
/// naming are listed; the rest fall back to a generic description.
pub fn read_dtc_sub_name(sub: u8) -> String {
    match sub {
        0x02 => "reportDTCByStatusMask".into(),
        0x0A => "reportSupportedDTC".into(),
        other => format!("subFunction 0x{other:02X} (see ISO 14229-1)"),
    }
}

/// Formats a 3-byte DTC (ISO 14229 / SAE J2012 bit layout) as e.g. `P0562`.
///
/// Bit layout: `b0[7:6]` = type (00=P, 01=C, 10=B, 11=U), then 16 value bits
/// spread over `b0[5:0]`, `b1[7:0]` and `b2[7:6]`; `b2[3:0]` is spare.
pub fn format_dtc(b0: u8, b1: u8, b2: u8) -> String {
    const LETTERS: [&str; 4] = ["P", "C", "B", "U"];
    let letter = LETTERS[((b0 >> 6) & 0x03) as usize];
    let digits = ((b0 & 0x3F) as u32) << 10 | (b1 as u32) << 2 | ((b2 >> 6) as u32);
    format!("{letter}{digits:04X}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dtc_round_trip() {
        // P0562 (battery voltage) <-> 01 58 80
        assert_eq!(format_dtc(0x01, 0x58, 0x80), "P0562");
        // U0100 (lost communication) <-> C0 40 00
        assert_eq!(format_dtc(0xC0, 0x40, 0x00), "U0100");
        // C-type example: C1234 <-> 44 8D 00
        assert_eq!(format_dtc(0x44, 0x8D, 0x00), "C1234");
    }

    #[test]
    fn sid_and_nrc_names() {
        assert_eq!(sid_name(0x22), Some("ReadDataByIdentifier"));
        assert_eq!(sid_name(0x99), None);
        assert_eq!(describe_sid(0x62), "ReadDataByIdentifier (response)");
        assert_eq!(describe_sid(0x7F), "NegativeResponse");
        assert_eq!(nrc_name(0x31), Some("requestOutOfRange"));
        assert_eq!(
            nrc_name(0x78),
            Some("requestCorrectlyReceivedResponsePending")
        );
        assert_eq!(nrc_name(0x05), None);
    }

    #[test]
    fn security_sub_functions() {
        assert_eq!(security_sub_name(0x05), "requestSeed (level 3)");
        assert_eq!(security_sub_name(0x06), "sendKey (level 3)");
        assert_eq!(security_sub_name(0x09), "requestSeed (level 5)");
        assert_eq!(security_sub_name(0x0A), "sendKey (level 5)");
    }
}
