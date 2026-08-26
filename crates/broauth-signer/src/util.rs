use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::error::SignerError;

pub fn b64_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>, SignerError> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| SignerError::Malformed(format!("invalid base64: {e}")))
}
