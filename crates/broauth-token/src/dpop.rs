use std::collections::BTreeMap;

use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier as DalekVerifier, VerifyingKey};
use p256::ecdsa::signature::Verifier as P256Verifier;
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
/// embedded: `alg` must be one of a small, closed allow-list this module
/// itself picks based on `jwk.kty`/`jwk.crv` - never whatever the header
/// merely claims. Two families are accepted:
///
/// - `"EdDSA"` or `"Ed25519"` (RFC 9864's fully-specified identifier for
///   the same operation, both accepted) with `jwk.kty`/`jwk.crv` exactly
///   `"OKP"`/`"Ed25519"` - this coordinator's own DPoP proofs
///   (`create_dpop_proof`) are always this shape.
/// - `"ES256"` with `jwk.kty`/`jwk.crv` exactly `"EC"`/`"P-256"` - added
///   because real, mainstream OIDC/DPoP client libraries (`openid-client`
///   and others) default to ES256 with no documented way to force
///   Ed25519, so a verifier that only ever accepted Ed25519 could not
///   interoperate with an unmodified relying-party library at all
///   (docs/DESIGN_DELTA.md's own developer-integration finding). This
///   coordinator never *creates* an ES256 proof itself - only verifies
///   one a caller presents.
///
/// Every combination outside these two exact pairs is rejected - this is
/// not a generic "accept whatever `alg` says", which is exactly the shape
/// of a real alg-confusion vulnerability; each `alg` is checked against
/// the *specific* `kty`/`crv` RFC 8037/RFC 7518 mandate for it, not
/// independently trusted.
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
    /// REQUIRED for EC public keys (RFC 7518 §6.2.1), absent for OKP -
    /// `Option` here, not defaulted to empty, so a caller can't smuggle an
    /// EC-shaped key through with `y` silently missing.
    #[serde(default)]
    y: Option<String>,
    /// Everything else the JWK carried. Captured, not discarded, so `d` can
    /// be detected - see the private-key check in `verify_dpop_proof`.
    #[serde(flatten)]
    other: BTreeMap<String, serde_json::Value>,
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
fn jwk_thumbprint_okp(crv: &str, kty: &str, x: &str) -> String {
    let canonical = format!(r#"{{"crv":"{crv}","kty":"{kty}","x":"{x}"}}"#);
    let digest = Sha256::digest(canonical.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// RFC 7638 JWK Thumbprint for an EC key: the required members for the
/// P-256/P-384/P-521 curves (RFC 7518 §6.2.1) are `crv`, `kty`, `x`, `y` -
/// one more member than OKP, and in a different lexicographic position
/// (`x` before `y`) - verified directly against RFC 7638 §3.2's own text
/// naming exactly these four members for these curves, not assumed by
/// analogy with the OKP case above.
fn jwk_thumbprint_ec(crv: &str, kty: &str, x: &str, y: &str) -> String {
    let canonical = format!(r#"{{"crv":"{crv}","kty":"{kty}","x":"{x}","y":"{y}"}}"#);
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

    // `x5c` joins the list this crate already refused. It is not an RFC 9449
    // requirement - the RFC's §4.3 list does not mention any of these four -
    // but all three of this project's DPoP verifiers (this crate,
    // examples/protected-api/dpop-verifier.mjs, verify_dpop.py) must agree on
    // the stateless validation layer, and `x5c` was the one place they did
    // not: Node and Python rejected it, this crate ignored it. Not exploitable
    // on its own, because the key always comes from `jwk` and `x5c` was never
    // read - but three implementations disagreeing about what a valid proof
    // looks like is the drift the shared corpus
    // (`tests/dpop_contract_tests.rs`) now exists to catch.
    for forbidden in ["jku", "x5u", "x5c", "crit"] {
        if header.other.contains_key(forbidden) {
            return Err(VerifyError::DisallowedHeaderField(forbidden));
        }
    }
    if header.typ != "dpop+jwt" {
        return Err(VerifyError::Malformed);
    }

    // RFC 9449 §4.3 item 7: "The jwk JOSE Header Parameter does not contain a
    // private key." A normative MUST that this crate did not enforce while
    // both other verifiers did - found by deriving the contract from the RFC
    // rather than from any implementation.
    //
    // Not an attack an adversary mounts against you: a proof carrying `d`
    // leaks the CLIENT's own key. That is exactly why refusing it matters. A
    // client that serialises its whole JWK has just written its private key
    // into every request, and from there into logs, proxies and traces.
    // Rejecting the proof is how it finds out; accepting one silently is how
    // a key leak goes unnoticed.
    if header.jwk.other.contains_key("d") {
        return Err(VerifyError::DisallowedHeaderField("jwk.d"));
    }

    let signature_bytes = b64_decode(signature_b64)?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    // RFC 9864 (Oct 2025, docs/PROTOCOL_CONFORMANCE.md) deprecates the
    // "polymorphic" `"EdDSA"` identifier (needs `crv` to fully determine
    // the operation) in favor of the "fully-specified" `"Ed25519"` one -
    // both accepted, never narrows: every proof that verified before still
    // does. `alg` is checked *together with* `kty`/`crv`, never alone - an
    // `alg` that doesn't match its own key type/curve is rejected outright
    // by falling through to the final `AlgorithmMismatch`, not silently
    // reinterpreted as whichever branch happens to parse.
    let jkt = if (header.alg == "EdDSA" || header.alg == "Ed25519")
        && header.jwk.kty == "OKP"
        && header.jwk.crv == "Ed25519"
    {
        let public_key_bytes = b64_decode(&header.jwk.x)?;
        let public_key_array: [u8; 32] = public_key_bytes
            .try_into()
            .map_err(|_| VerifyError::Malformed)?;
        let public_key =
            VerifyingKey::from_bytes(&public_key_array).map_err(|_| VerifyError::Malformed)?;

        let signature_array: [u8; 64] = signature_bytes
            .as_slice()
            .try_into()
            .map_err(|_| VerifyError::SignatureInvalid)?;
        let signature = Signature::from_bytes(&signature_array);

        public_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| VerifyError::SignatureInvalid)?;

        jwk_thumbprint_okp(&header.jwk.crv, &header.jwk.kty, &header.jwk.x)
    } else if header.alg == "ES256" && header.jwk.kty == "EC" && header.jwk.crv == "P-256" {
        let y = header.jwk.y.as_deref().ok_or(VerifyError::Malformed)?;
        let x_bytes = b64_decode(&header.jwk.x)?;
        let y_bytes = b64_decode(y)?;
        if x_bytes.len() != 32 || y_bytes.len() != 32 {
            return Err(VerifyError::Malformed);
        }
        // Uncompressed SEC1 point: 0x04 || X (32 bytes) || Y (32 bytes) -
        // the standard encoding `VerifyingKey::from_sec1_bytes` expects,
        // built directly from the JWK's separate x/y members (RFC 7518
        // §6.2.1) rather than assuming any other point encoding.
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(&x_bytes);
        sec1.extend_from_slice(&y_bytes);
        let public_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|_| VerifyError::Malformed)?;

        // RFC 7518 §3.4: the JWS ES256 signature is R || S, each a
        // 32-byte big-endian fixed-width octet string (64 bytes total) -
        // not DER/ASN.1 - verified against the RFC's own worked
        // description before writing this, not assumed.
        if signature_bytes.len() != 64 {
            return Err(VerifyError::SignatureInvalid);
        }
        let signature = p256::ecdsa::Signature::from_slice(&signature_bytes)
            .map_err(|_| VerifyError::SignatureInvalid)?;

        public_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| VerifyError::SignatureInvalid)?;

        jwk_thumbprint_ec(&header.jwk.crv, &header.jwk.kty, &header.jwk.x, y)
    } else {
        return Err(VerifyError::AlgorithmMismatch);
    };

    let payload_bytes = b64_decode(payload_b64)?;
    let claims: RawDpopClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| VerifyError::Malformed)?;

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
