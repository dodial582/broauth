use std::collections::BTreeMap;

use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier as DalekVerifier, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::VerifyError;

#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};
/// `std::time::SystemTime::now()` compiles fine on `wasm32-unknown-unknown`
/// but panics unconditionally at runtime ("time not implemented on this
/// platform") - there is no OS clock for that target. Found only by an
/// actual browser run of `broauth-web` (docs/DESIGN_DELTA.md) - a wasm32
/// *compile* check alone does not exercise this code path. `web_time`'s
/// `SystemTime` is a drop-in-API-compatible type backed by `Date.now()` in
/// a browser; non-wasm targets keep using the real `std` clock unchanged.
#[cfg(target_arch = "wasm32")]
use web_time::{SystemTime, UNIX_EPOCH};

/// RFC 9449 DPoP proofs are self-signed: the public key travels *inside* the
/// token via the `jwk` header claim, so any server can verify one without
/// prior knowledge of the client's key. This is a structurally different
/// trust model from `Verifier`/`BoundKey` (key bound at construction time,
/// external to the token) and deliberately lives in its own module rather
/// than being bolted onto that one - conflating "key supplied out-of-band" and
/// "key embedded in the token" into one code path is exactly the kind of
/// ambiguity that enables confusion attacks elsewhere in this codebase, so
/// they're kept structurally separate here too.
///
/// What's still fixed, not attacker-controlled, despite the key being
/// embedded: the algorithm. `alg` must be exactly `"EdDSA"` or `"Ed25519"`
/// (RFC 9864's fully-specified identifier for the same operation - both
/// accepted, see `verify_dpop_proof`) and `jwk.kty`/`jwk.crv` must be
/// exactly `"OKP"`/`"Ed25519"` - there is no path here that accepts any
/// other algorithm or key type, so this isn't a reintroduction of
/// alg-confusion risk, just two spellings (one current, one deprecated but
/// still real) of the same RFC-mandated place for the key to live.
#[derive(Debug, Deserialize)]
struct RawDpopHeader {
    alg: String,
    typ: String,
    jwk: RawJwk,
    #[serde(flatten)]
    other: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RawJwk {
    kty: String,
    crv: String,
    x: String,
}

#[derive(Debug, Deserialize)]
struct RawDpopClaims {
    htm: String,
    htu: String,
    iat: u64,
    jti: String,
    /// RFC 9449 §4.3: base64url(SHA-256(access_token)), present only on a
    /// proof accompanying a request that also carries an access token.
    /// Optional at this format-verification layer on purpose - not every
    /// DPoP proof this codebase verifies accompanies a token yet (the
    /// login-establishing proof and the token-endpoint's own proof both
    /// predate any token existing); whether `ath` is *required* is call-site
    /// policy, decided by `broauth-server`'s DPoP middleware, the same
    /// separation of concerns this module's own doc comment already states
    /// for freshness/replay/method-URL checks.
    #[serde(default)]
    ath: Option<String>,
}

/// A successfully verified DPoP proof: the claims it made, and the JWK
/// Thumbprint (RFC 7638) of the key that signed it - the value a caller binds
/// to a `sessions` row and checks on every subsequent request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDpopProof {
    pub htm: String,
    pub htu: String,
    pub iat: u64,
    pub jti: String,
    pub jkt: String,
    pub ath: Option<String>,
}

fn b64_decode(input: &str) -> Result<Vec<u8>, VerifyError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| VerifyError::Malformed)
}

/// RFC 7638 JWK Thumbprint for an OKP key: SHA-256 over the canonical JSON
/// object containing *only* the required members, in lexicographic order,
/// with no whitespace - `{"crv":"Ed25519","kty":"OKP","x":"..."}` (verified
/// against RFC 8037 §2's own worked description of this exact ordering, not
/// assumed). Field-name literals are written out directly here rather than
/// built from a serde-derived struct specifically so nothing can silently
/// reorder them.
fn jwk_thumbprint(crv: &str, kty: &str, x: &str) -> String {
    let canonical = format!(r#"{{"crv":"{crv}","kty":"{kty}","x":"{x}"}}"#);
    let digest = Sha256::digest(canonical.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// Verifies a compact JWS as an RFC 9449 DPoP proof: strict header shape
/// (`alg`, `typ`, `jwk` only - no `jku`/`x5u`/`crit`, `alg` must be
/// `"EdDSA"` or `"Ed25519"`, key type/curve must be OKP/Ed25519),
/// signature verification against the
/// embedded key, and presence of all four required claims (`htm`, `htu`,
/// `iat`, `jti`). Returns the claims plus the RFC 7638 thumbprint of the
/// verifying key - it does not itself check freshness, replay, method/URL
/// matching, or session binding; those are call-site policy (see
/// `broauth-server`'s DPoP middleware), not something a token-format
/// verifier should decide unilaterally.
pub fn verify_dpop_proof(token: &str) -> Result<VerifiedDpopProof, VerifyError> {
    let mut segments = token.split('.');
    let header_b64 = segments.next().ok_or(VerifyError::Malformed)?;
    let payload_b64 = segments.next().ok_or(VerifyError::Malformed)?;
    let signature_b64 = segments.next().ok_or(VerifyError::Malformed)?;
    if segments.next().is_some() {
        return Err(VerifyError::Malformed);
    }

    let header_bytes = b64_decode(header_b64)?;
    let header: RawDpopHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| VerifyError::Malformed)?;

    for forbidden in ["jku", "x5u", "crit"] {
        if header.other.contains_key(forbidden) {
            return Err(VerifyError::DisallowedHeaderField(forbidden));
        }
    }
    // RFC 9864 (Oct 2025, docs/PROTOCOL_CONFORMANCE.md) deprecates the
    // "polymorphic" `"EdDSA"` identifier (needs `crv` to fully determine
    // the operation) in favor of the "fully-specified" `"Ed25519"` one - a
    // real, current, mainstream OIDC client library emits the latter by
    // default and was rejected outright before this widened to accept
    // both. Never narrows: every proof that verified before still does.
    if header.alg != "EdDSA" && header.alg != "Ed25519" {
        return Err(VerifyError::AlgorithmMismatch);
    }
    if header.typ != "dpop+jwt" {
        return Err(VerifyError::Malformed);
    }
    if header.jwk.kty != "OKP" || header.jwk.crv != "Ed25519" {
        return Err(VerifyError::AlgorithmMismatch);
    }

    let public_key_bytes = b64_decode(&header.jwk.x)?;
    let public_key_array: [u8; 32] = public_key_bytes
        .try_into()
        .map_err(|_| VerifyError::Malformed)?;
    let public_key =
        VerifyingKey::from_bytes(&public_key_array).map_err(|_| VerifyError::Malformed)?;

    let signature_bytes = b64_decode(signature_b64)?;
    let signature_array: [u8; 64] = signature_bytes
        .as_slice()
        .try_into()
        .map_err(|_| VerifyError::SignatureInvalid)?;
    let signature = Signature::from_bytes(&signature_array);

    let signing_input = format!("{header_b64}.{payload_b64}");
    public_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| VerifyError::SignatureInvalid)?;

    let payload_bytes = b64_decode(payload_b64)?;
    let claims: RawDpopClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| VerifyError::Malformed)?;

    let jkt = jwk_thumbprint(&header.jwk.crv, &header.jwk.kty, &header.jwk.x);

    Ok(VerifiedDpopProof {
        htm: claims.htm,
        htu: claims.htu,
        iat: claims.iat,
        jti: claims.jti,
        jkt,
        ath: claims.ath,
    })
}

/// RFC 9449 §4.3: `base64url(SHA-256(access_token))`, computed over the
/// access token exactly as it appears on the wire (the `Authorization`
/// header's token value) - the one true way both a proof's creator and its
/// verifier must derive `ath`, kept here so neither side can drift from the
/// other on hash function, encoding, or input bytes.
pub fn access_token_hash(access_token: &str) -> String {
    b64_encode(&Sha256::digest(access_token.as_bytes()))
}

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Creates an RFC 9449-shaped DPoP proof: header carries `alg`, `typ`, and the
/// signer's own public key as an embedded `jwk` (OKP/Ed25519), so any server
/// can verify it via `verify_dpop_proof` without prior knowledge of the key.
/// `jti` and `iat` are generated here, not supplied by the caller, so nothing
/// upstream can accidentally reuse a `jti` across two proofs.
pub fn create_dpop_proof(signing_key: &SigningKey, htm: &str, htu: &str) -> String {
    create_dpop_proof_inner(signing_key, htm, htu, None)
}

/// Same as `create_dpop_proof`, but with the `ath` claim (RFC 9449 §4.3)
/// binding this proof to `access_token` - what a caller presenting a
/// previously-issued access token alongside this proof must produce.
pub fn create_dpop_proof_with_ath(
    signing_key: &SigningKey,
    htm: &str,
    htu: &str,
    access_token: &str,
) -> String {
    create_dpop_proof_inner(signing_key, htm, htu, Some(access_token_hash(access_token)))
}

fn create_dpop_proof_inner(
    signing_key: &SigningKey,
    htm: &str,
    htu: &str,
    ath: Option<String>,
) -> String {
    let verifying_key = signing_key.verifying_key();
    let x = b64_encode(verifying_key.as_bytes());

    let header = serde_json::json!({
        "alg": "EdDSA",
        "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x},
    });

    let mut jti_bytes = [0u8; 16];
    rand::fill(&mut jti_bytes);
    let jti = jti_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let iat = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut payload = serde_json::json!({"htm": htm, "htu": htu, "iat": iat, "jti": jti});
    if let Some(ath) = ath {
        payload["ath"] = serde_json::Value::String(ath);
    }

    // Infallible: same reasoning as sign.rs - serializing an already-constructed
    // serde_json::Value cannot fail.
    #[allow(clippy::expect_used)]
    let header_b64 =
        b64_encode(&serde_json::to_vec(&header).expect("Value serialization is infallible"));
    #[allow(clippy::expect_used)]
    let payload_b64 =
        b64_encode(&serde_json::to_vec(&payload).expect("Value serialization is infallible"));
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = signing_key.sign(signing_input.as_bytes());

    format!("{signing_input}.{}", b64_encode(&signature.to_bytes()))
}
