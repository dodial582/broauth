//! RFC 6749 §2.3/§2.3.1: one authentication method, form-encoded Basic
//! credentials; public client identification is not proof of client identity.
use super::error::OidcError;
use crate::repository::{OAuthClientRepository, OAuthClientRow};
use crate::state::AppState;
use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub struct Credentials {
    pub id: String,
    secret: Option<String>,
    basic: bool,
}

fn decode_form_part(value: &str) -> Result<String, OidcError> {
    let bytes = value.as_bytes();
    for (i, byte) in bytes.iter().enumerate() {
        if *byte == b'%'
            && (i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit())
        {
            return Err(OidcError::InvalidClientBasic);
        }
    }
    let decoded = url::form_urlencoded::parse(format!("v={value}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .ok_or(OidcError::InvalidClientBasic)?;
    if decoded.contains('\u{fffd}') {
        return Err(OidcError::InvalidClientBasic);
    }
    Ok(decoded)
}

pub fn credentials(
    headers: &HeaderMap,
    id: Option<&str>,
    secret: Option<&str>,
) -> Result<Credentials, OidcError> {
    if let Some(value) = headers.get(axum::http::header::AUTHORIZATION) {
        if headers
            .get_all(axum::http::header::AUTHORIZATION)
            .iter()
            .count()
            != 1
            || id.is_some()
            || secret.is_some()
        {
            return Err(OidcError::InvalidRequest);
        }
        let value = value.to_str().map_err(|_| OidcError::InvalidClientBasic)?;
        let (scheme, encoded) = value.split_once(' ').ok_or(OidcError::InvalidClientBasic)?;
        if !scheme.eq_ignore_ascii_case("Basic") {
            return Err(OidcError::InvalidClientBasic);
        }
        let decoded = STANDARD
            .decode(encoded)
            .map_err(|_| OidcError::InvalidClientBasic)?;
        let decoded = String::from_utf8(decoded).map_err(|_| OidcError::InvalidClientBasic)?;
        let (id, secret) = decoded
            .split_once(':')
            .ok_or(OidcError::InvalidClientBasic)?;
        return Ok(Credentials {
            id: decode_form_part(id)?,
            secret: Some(decode_form_part(secret)?),
            basic: true,
        });
    }
    Ok(Credentials {
        id: id
            .filter(|v| !v.is_empty())
            .ok_or(OidcError::InvalidClient)?
            .to_owned(),
        secret: secret.map(str::to_owned),
        basic: false,
    })
}

pub async fn authenticate(
    state: &AppState,
    credentials: &Credentials,
) -> Result<OAuthClientRow, OidcError> {
    let failure = || {
        if credentials.basic {
            OidcError::InvalidClientBasic
        } else {
            OidcError::InvalidClient
        }
    };
    let client = OAuthClientRepository::new(&state.pool)
        .find_by_id(&credentials.id)
        .await?
        .ok_or_else(failure)?;
    match (&client.client_secret_hash, &credentials.secret) {
        (Some(expected), Some(provided)) => {
            let computed = crate::util::base64_encode(&Sha256::digest(provided.as_bytes()));
            if !bool::from(computed.as_bytes().ct_eq(expected.as_bytes())) {
                return Err(failure());
            }
        }
        (Some(_), None) | (None, Some(_)) => return Err(failure()),
        (None, None) => {}
    }
    Ok(client)
}
