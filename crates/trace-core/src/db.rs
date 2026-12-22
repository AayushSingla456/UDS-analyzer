//! Trace database: a JSON profile that maps DIDs, DTCs, routines and security
//! levels to human-readable names and value interpretations.
//!
//! Example (`configs/cm2450k.example.json`):
//!
//! ```json
//! {
//!   "module_name": "CM2450K",
//!   "p2_star_unit_ms": 100,
//!   "dids": {
//!     "86CA": { "name": "Software status", "type": "u32" },
//!     "22A7": { "name": "Part number", "type": "ascii" }
//!   },
//!   "routines": { "FF00": { "name": "Pre-flash erase" } },
//!   "security_levels": { "3": { "name": "Flashing level" } },
//!   "dtcs": { "P0562": { "name": "System voltage low" } }
//! }
//! ```

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

fn default_p2_star_unit() -> u32 {
    1
}

/// A loaded trace database profile.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct TraceDb {
    #[serde(default)]
    pub module_name: Option<String>,
    /// Multiplier applied to the raw P2* value of 0x50 responses:
    /// 1 = milliseconds (ISO default), 100 = 100 ms units.
    #[serde(default = "default_p2_star_unit")]
    pub p2_star_unit_ms: u32,
    #[serde(default)]
    dids: HashMap<String, DidEntry>,
    #[serde(default)]
    dtcs: HashMap<String, DbcEntry>,
    #[serde(default)]
    routines: HashMap<String, RoutineEntry>,
    #[serde(default)]
    security_levels: HashMap<String, SecurityLevelEntry>,
}

/// How a DID data record should be interpreted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DidValueType {
    /// Guess: ASCII when printable, else unsigned integer when 1/2/4/8 bytes.
    #[default]
    Auto,
    Raw,
    Ascii,
    U8,
    U16,
    U32,
    U64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct DidEntry {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "type", default)]
    pub value_type: DidValueType,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct DbcEntry {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RoutineEntry {
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct SecurityLevelEntry {
    #[serde(default)]
    pub name: Option<String>,
}

/// Normalizes a hex-ish key ("0x86ca", "86CA", " 86ca ") to canonical
/// upper-case, zero-padded form.
fn norm_hex(key: &str, width: usize) -> String {
    let t = key.trim().trim_start_matches("0x").trim_start_matches("0X");
    match u32::from_str_radix(t, 16) {
        Ok(v) => format!("{v:0width$X}"),
        Err(_) => key.trim().to_uppercase(),
    }
}

impl TraceDb {
    pub fn from_json_str(s: &str) -> Result<Self, serde_json::Error> {
        let mut db: TraceDb = serde_json::from_str(s)?;
        db.normalize();
        Ok(db)
    }

    fn normalize(&mut self) {
        let dids = std::mem::take(&mut self.dids);
        self.dids = dids
            .into_iter()
            .map(|(k, v)| (norm_hex(&k, 4), v))
            .collect();
        let routines = std::mem::take(&mut self.routines);
        self.routines = routines
            .into_iter()
            .map(|(k, v)| (norm_hex(&k, 4), v))
            .collect();
        let dtcs = std::mem::take(&mut self.dtcs);
        self.dtcs = dtcs
            .into_iter()
            .map(|(k, v)| (k.trim().to_uppercase(), v))
            .collect();
        let levels = std::mem::take(&mut self.security_levels);
        self.security_levels = levels
            .into_iter()
            .map(|(k, v)| (k.trim().to_string(), v))
            .collect();
    }

    pub fn did(&self, did: u16) -> Option<&DidEntry> {
        self.dids.get(&format!("{did:04X}"))
    }

    pub fn routine(&self, id: u16) -> Option<&RoutineEntry> {
        self.routines.get(&format!("{id:04X}"))
    }

    pub fn dtc(&self, code: &str) -> Option<&DbcEntry> {
        self.dtcs.get(code.trim().to_uppercase().as_str())
    }

    pub fn security_level(&self, level: u8) -> Option<&SecurityLevelEntry> {
        self.security_levels.get(&level.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "module_name": "CM2450K",
        "p2_star_unit_ms": 100,
        "dids": {
            "0x86ca": { "name": "Software status", "type": "u32" },
            "22A7":   { "name": "Part number", "type": "ascii" }
        },
        "routines": { "ff00": { "name": "Pre-flash erase" } },
        "security_levels": { " 3 ": { "name": "Flashing level" } },
        "dtcs": { "p0562": { "name": "System voltage low" } }
    }"#;

    #[test]
    fn loads_and_normalizes() {
        let db = TraceDb::from_json_str(SAMPLE).unwrap();
        assert_eq!(db.module_name.as_deref(), Some("CM2450K"));
        assert_eq!(db.p2_star_unit_ms, 100);
        // keys normalized: 0x86ca -> 86CA
        let d = db.did(0x86CA).expect("DID 86CA");
        assert_eq!(d.name.as_deref(), Some("Software status"));
        assert_eq!(d.value_type, DidValueType::U32);
        assert!(db.did(0x22A7).is_some());
        assert!(db.did(0x9999).is_none());
        assert_eq!(
            db.routine(0xFF00).and_then(|r| r.name.as_deref()),
            Some("Pre-flash erase")
        );
        assert_eq!(
            db.security_level(3).and_then(|s| s.name.as_deref()),
            Some("Flashing level")
        );
        assert_eq!(
            db.dtc("P0562").and_then(|d| d.name.as_deref()),
            Some("System voltage low")
        );
        assert_eq!(
            db.dtc("p0562").and_then(|d| d.name.as_deref()),
            Some("System voltage low")
        );
    }

    #[test]
    fn empty_json_defaults() {
        let db = TraceDb::from_json_str("{}").unwrap();
        assert_eq!(db.p2_star_unit_ms, 1);
        assert!(db.did(0x1234).is_none());
    }
}
