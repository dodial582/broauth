use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::error::ServerError;

pub fn base64_decode(input: &str) -> Result<Vec<u8>, ServerError> {
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| ServerError::MalformedRequest)
}

pub fn base64_encode(input: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(input)
}
