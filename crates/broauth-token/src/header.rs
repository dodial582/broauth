use std::collections::BTreeMap;

use base64::Engine;
use serde::Deserialize;

use crate::error::VerifyError;

#[derive(Deserialize)]
struct RawHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    /// Everything else in the header lands here, purely so we can check for
    /// dangerous fields below. No field captured here is ever used to make a
    /// verification decision.
    #[serde(flatten)]
    other: BTreeMap<String, serde_json::Value>,
}

pub(crate) struct StrictHeader {
    pub alg: String,
    pub kid: Option<String>,
}

/// Parses a JWT header with hard rejection (not filtering) of the header fields
/// this crate refuses to ever act on: `jku`/`x5u` (key-fetch-by-URL, an SSRF and
/// key-confusion vector) and `crit` (would claim some extension is mandatory that
/// this crate doesn't implement). There is no code path anywhere else in this
/// crate that reads these fields even if they were let through - this check
/// exists to fail loudly and early, not because a later stage depends on it.
pub(crate) fn parse_header_strict(header_b64: &str) -> Result<StrictHeader, VerifyError> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| VerifyError::Malformed)?;
    let raw: RawHeader = serde_json::from_slice(&bytes).map_err(|_| VerifyError::Malformed)?;

    for forbidden in ["jku", "x5u", "crit"] {
        if raw.other.contains_key(forbidden) {
            return Err(VerifyError::DisallowedHeaderField(forbidden));
        }
    }

    Ok(StrictHeader {
        alg: raw.alg,
        kid: raw.kid,
    })
}
