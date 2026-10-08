//! RS256 signing mode (release blocker B4, `docs/DESIGN_DELTA.md`) -
//! **id_token signing only**. OpenID Connect Discovery 1.0 Section 3's own
//! text ("The algorithm RS256 MUST be included") is the one requirement
//! `docs/DESIGN_DELTA.md` item 33 documents this project as deliberately
//! not meeting by default; this module is the opt-in escape hatch for an
//! operator whose relying parties hard-require it, read directly against
//! OpenID Connect Core 1.0 Section 3.1.3.7 ("ID Token") before writing any
//! of this - that section requires `RS256` support be *available*, not
//! that `EdDSA` be dropped, which is exactly why this is an additive,
//! opt-in mode (`BROAUTH_SIGNING_ALG=RS256`) rather than a replacement.
//!
//! **Deliberately built on `aws-lc-rs`, not the pure-Rust `rsa` crate**:
//! the first draft used `rsa` (RustCrypto), and `cargo deny check` -
//! this project's own required, CI-enforced gate - correctly failed it on
//! `RUSTSEC-2023-0071` (the "Marvin Attack": a real, currently-unpatched,
//! network-observable timing side-channel in that crate's RSA
//! implementation - "No safe upgrade is available" per the advisory
//! itself). Since id_token issuance is reachable over the real network on
//! every `/v1/oidc/token` call, that is not a theoretical risk for this
//! codebase. `aws-lc-rs` (AWS-LC's constant-time RSA, already a real,
//! already-compiling transitive dependency of this crate's own
//! `reqwest`/`rustls` stack, confirmed by `cargo tree -i aws-lc-rs` before
//! choosing it) has no such advisory and was chosen instead - see
//! `docs/DESIGN_DELTA.md` for the full account of finding and correcting
//! this.
//!
//! Deliberately **not** implemented via `broauth-token`'s `BoundKey`/
//! `Verifier` - that crate's closed, alg-confusion-proof enum has no RSA
//! variant by design ("the algorithm is bound here, not read from the
//! token" - see its own module doc comment), and every other credential
//! type in this codebase (DPoP proofs, FROST-signed user/admin
//! credentials) relies on that enum staying exactly as narrow as it is
//! today. Adding an RSA variant there would widen the trust surface for
//! every existing caller, not just this new, narrow id_token path - so
//! RS256 signing/verification lives here instead, used by exactly one
//! caller (`id_token::build_id_token`) for exactly one token type.
//!
//! **Scope, stated precisely (docs/DESIGN_DELTA.md)**: `BROAUTH_SIGNING_ALG=RS256`
//! changes exactly three things - the id_token's signing algorithm, the
//! RSA public key's presence in `GET /.well-known/jwks.json`, and
//! `id_token_signing_alg_values_supported` in discovery. It changes
//! nothing else: the OAuth access token's `token_type` remains `"DPoP"`
//! in both modes, and every protected endpoint's DPoP-proof enforcement
//! (`dpop::verify_fresh_dpop_proof`/`AuthenticatedSession`) is completely
//! unaffected - this module has no relationship to that code at all.
use std::io;
use std::path::{Path, PathBuf};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, KeyPair as _, RsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::error::ServerError;

/// Fixed, distinct from the FROST group key's numeric `issuer_key_version`
/// `kid` (`routes::oidc::jwks::jwks`) - the two key types must never be
/// ambiguous to a relying party matching a JWT header's `kid` against
/// `jwks_uri`'s entries.
pub const RSA_KID: &str = "rsa-1";

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn rsa_key_path(secrets_dir: &Path) -> PathBuf {
    secrets_dir.join("rsa-signing-key.age")
}

/// Loads this coordinator's RS256 signing key, generating and persisting a
/// fresh 2048-bit key on first run - the same age-encrypt-to-self at-rest
/// pattern `config::load` already uses for the OPAQUE server config, keyed
/// to the same `at_rest_identity`. `docs/DEPLOYMENT.md` §6's shard-loss
/// section applies identically here: losing that identity without a
/// backup makes this key permanently unrecoverable, exactly like every
/// other age-encrypted secret in this deployment (not a FROST share - a
/// single RSA key has no threshold/DKG ceremony to run; there is nothing
/// to distribute - but held under the same at-rest discipline).
///
/// Generation happens only when no key file exists: any other read error
/// refuses startup rather than replacing a key relying parties already
/// trust. Publication is create-only (`write_once_durably`), so
/// coordinators starting together on a fresh volume all reload and sign
/// with the one key that was published first.
pub fn load_or_generate(
    secrets_dir: &Path,
    at_rest_identity: &age::x25519::Identity,
) -> Result<RsaKeyPair, ServerError> {
    let path = rsa_key_path(secrets_dir);
    match broauth_durable_file::read_published(&path) {
        Ok(ciphertext) => decode_key(&ciphertext, at_rest_identity),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(ServerError::Internal(format!(
            "cannot read RS256 signing key: {e}"
        ))),
        Err(_) => {
            let key = RsaKeyPair::generate(KeySize::Rsa2048)
                .map_err(|e| ServerError::Internal(format!("RSA keygen failed: {e}")))?;
            let der: aws_lc_rs::encoding::Pkcs8V1Der = key.as_der().map_err(|e| {
                ServerError::Internal(format!("cannot encode RS256 signing key: {e}"))
            })?;
            let ciphertext =
                age::encrypt(&at_rest_identity.to_public(), der.as_ref()).map_err(|e| {
                    ServerError::Internal(format!("cannot encrypt RS256 signing key: {e}"))
                })?;
            broauth_durable_file::write_once_durably(&path, &ciphertext, 0o600).map_err(|e| {
                ServerError::Internal(format!("cannot publish RS256 signing key: {e}"))
            })?;
            let published = broauth_durable_file::read_published(&path).map_err(|e| {
                ServerError::Internal(format!("cannot read published RS256 signing key: {e}"))
            })?;
            decode_key(&published, at_rest_identity)
        }
    }
}

fn decode_key(
    ciphertext: &[u8],
    at_rest_identity: &age::x25519::Identity,
) -> Result<RsaKeyPair, ServerError> {
    let plaintext = age::decrypt(at_rest_identity, ciphertext)
        .map_err(|e| ServerError::Internal(format!("cannot decrypt RS256 signing key: {e}")))?;
    RsaKeyPair::from_pkcs8(&plaintext)
        .map_err(|e| ServerError::Internal(format!("corrupt RS256 signing key: {e}")))
}

/// Builds the `header.payload` bytes for an RS256 id_token - the same
/// REQUIRED claim shape `broauth_signing_input::id_token_signing_input`
/// builds for the EdDSA path (deliberately not shared code: that function
/// is Kani-verified for its own narrow injectivity property, and this
/// mode's header/kid differ enough that reusing it would mean threading
/// an `alg` parameter through a formally-verified crate's signature for a
/// path that isn't itself Kani-verified - see this module's own doc
/// comment on why RS256 stays fully separate).
fn rs256_signing_input(
    issuer_url: &str,
    user_id: uuid::Uuid,
    client_id: &str,
    issued_at: i64,
    expires_at: i64,
    nonce: Option<&str>,
) -> Result<String, serde_json::Error> {
    let header = json!({
        "alg": "RS256",
        "typ": "JWT",
        "kid": RSA_KID,
    });
    let mut claims = json!({
        "iss": issuer_url,
        "sub": user_id.to_string(),
        "aud": client_id,
        "exp": expires_at,
        "iat": issued_at,
    });
    if let Some(nonce) = nonce {
        claims["nonce"] = json!(nonce);
    }
    let header_b64 = b64(&serde_json::to_vec(&header)?);
    let payload_b64 = b64(&serde_json::to_vec(&claims)?);
    Ok(format!("{header_b64}.{payload_b64}"))
}

/// Signs an id_token with RS256 (RSASSA-PKCS1-v1_5 using SHA-256, per JWA
/// RFC 7518 Section 3.3, via `aws-lc-rs`'s constant-time implementation -
/// see this module's own doc comment for why not the `rsa` crate) and
/// returns the complete compact JWT (`header.payload.signature`, all
/// base64url, no padding).
pub fn sign_id_token(
    rsa_key: &RsaKeyPair,
    issuer_url: &str,
    user_id: uuid::Uuid,
    client_id: &str,
    issued_at: i64,
    expires_at: i64,
    nonce: Option<&str>,
) -> Result<String, ServerError> {
    let signing_input =
        rs256_signing_input(issuer_url, user_id, client_id, issued_at, expires_at, nonce)?;
    let mut signature_bytes = vec![0u8; rsa_key.public_modulus_len()];
    rsa_key
        .sign(
            &signature::RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signing_input.as_bytes(),
            &mut signature_bytes,
        )
        .map_err(|e| ServerError::Internal(format!("RS256 signing failed: {e}")))?;
    Ok(format!("{signing_input}.{}", b64(&signature_bytes)))
}

/// The RS256 public key's JWK entry (RFC 7518 Section 6.3.1: `kty:"RSA"`,
/// `n`/`e` as base64url-encoded big-endian unsigned integers, no leading
/// zero byte - `PublicKey::modulus`/`::exponent`, via the `ring-io`
/// feature, already strip it) for `GET /.well-known/jwks.json` alongside
/// the FROST group's OKP/Ed25519 entry.
pub fn public_jwk(rsa_key: &RsaKeyPair) -> Value {
    let public_key = rsa_key.public_key();
    json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": RSA_KID,
        "n": b64(public_key.modulus().big_endian_without_leading_zero()),
        "e": b64(public_key.exponent().big_endian_without_leading_zero()),
    })
}
