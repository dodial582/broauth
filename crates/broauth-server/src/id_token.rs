use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use uuid::Uuid;

use crate::config::IssuerConfig;
use crate::credential::frost_sign;
use crate::error::ServerError;

/// OIDC ID tokens are meant to be consumed once by the relying party's
/// backend right after the token endpoint issues them, not held as an
/// ongoing bearer credential the way the 1-hour session/credential
/// lifetimes elsewhere are - 5 minutes is a deliberately tight, real
/// choice, not copied from those other lifetimes.
const ID_TOKEN_LIFETIME_SECONDS: i64 = 300;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Builds and signs an OIDC ID token claiming the REQUIRED claims OpenID
/// Connect Core 1.0 Section 2 specifies for the Authorization Code Flow
/// (`iss`, `sub`, `aud`, `exp`, `iat`; `nonce` only when the authorization
/// request included one - `at_hash` is not required here, only for
/// Implicit/Hybrid flows, which this provider does not implement).
///
/// Signed via `credential::frost_sign` - the same threshold ceremony
/// `issue_credential` uses - not a separate, simpler Ed25519 key. This is
/// the highest-value token in the whole OIDC flow; it gets the same "no
/// single compromised process can forge one" property every other issued
/// credential already has. `docs/DESIGN_DELTA.md` item 33: `alg: "EdDSA"`
/// only, a deliberate, user-approved non-conformance with OIDC Discovery's
/// literal "RS256 MUST be included" text.
///
/// The actual `header.payload` construction is
/// `broauth_signing_input::id_token_signing_input` - a pure, synchronous,
/// dependency-free function in its own crate, not inlined here, so it can
/// be Kani-verified independently of this function's async HTTP
/// orchestration (`cargo kani -p broauth-signing-input`; see that crate's
/// doc comment and `docs/DESIGN_DELTA.md`'s Kani harness entry for why).
/// `user_id` must always come from an already-verified
/// `authorization_codes`/session row here - see
/// `routes::oidc::token::token` - never straight from request input.
pub async fn build_id_token(
    issuer: &IssuerConfig,
    http_client: &reqwest::Client,
    issuer_url: &str,
    user_id: Uuid,
    client_id: &str,
    nonce: Option<&str>,
) -> Result<String, ServerError> {
    let issued_at = Utc::now();
    let expires_at = issued_at + chrono::Duration::seconds(ID_TOKEN_LIFETIME_SECONDS);

    // Release blocker B4 (docs/DESIGN_DELTA.md, `rsa_signing`'s own module
    // doc comment): additive, opt-in RS256 mode. `rsa_signing_key` is only
    // ever `Some` when an operator has set `BROAUTH_SIGNING_ALG=RS256` -
    // every deployment that hasn't touches none of this branch, and the
    // EdDSA path below is byte-for-byte what this function always did.
    if let Some(rsa_key) = &issuer.rsa_signing_key {
        return crate::rsa_signing::sign_id_token(
            rsa_key,
            issuer_url,
            user_id,
            client_id,
            issued_at.timestamp(),
            expires_at.timestamp(),
            nonce,
        );
    }

    let signing_input = broauth_signing_input::id_token_signing_input(
        issuer_url,
        user_id,
        client_id,
        issuer.issuer_key_version,
        issued_at.timestamp(),
        expires_at.timestamp(),
        nonce,
    )?;

    let signature = frost_sign(issuer, http_client, signing_input.as_bytes()).await?;

    Ok(format!("{signing_input}.{}", b64(&signature)))
}
