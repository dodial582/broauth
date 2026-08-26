//! The pure, synchronous, side-effect-free heart of what `broauth-server`'s
//! coordinator signs: turning already-authorized fields into the exact
//! canonical bytes handed to `broauth_frost`'s two-round signing ceremony.
//!
//! `docs/AUDIT_NOTES.md`'s "what an auditor should look at first" section
//! names this exact construction step as the hardest property in the whole
//! system to verify by code review: `broauth_frost::aggregate` proves a
//! valid signature was produced over some exact bytes, never that those
//! bytes *should* have been signed. That decision is made entirely by the
//! two functions in this crate, before `broauth-server::credential::frost_sign`
//! is ever called.
//!
//! This crate is deliberately its own compilation unit - no sqlx, no
//! reqwest, no tokio, no async, no I/O of any kind, not even a workspace
//! `path` dependency on anything that has those. That isolation is not
//! just documentation: it is what makes `cargo kani -p broauth-signing-input`
//! tractable at all (Kani's bundled toolchain is an older pinned nightly
//! than `sqlx` requires - see `docs/DESIGN_DELTA.md`'s Kani harness entry
//! for the real, confirmed conflict this crate split resolves) and it is
//! what makes the functions here honestly "pure" rather than pure by
//! convention only.
//!
//! Neither function here can verify that its caller only ever supplies
//! already-authorized inputs - that remains exactly the caller-discipline
//! burden `docs/AUDIT_NOTES.md` already names (an auditor tracing every
//! caller of `frost_sign` by hand). The Kani proofs in this crate
//! (`cargo kani -p broauth-signing-input`) establish a narrower, still
//! meaningful property: that the encoding itself never collapses two
//! different authorized identities into byte-identical signed output. See
//! each proof's doc comment for the exact, honest scope of what is and is
//! not covered.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

/// Mirrors `broauth-server::credential::SignedFields` exactly - kept
/// private to this crate the same way the original was private to
/// `credential.rs`, since nothing outside `credential_signing_bytes` needs
/// to name this type.
#[derive(Serialize)]
struct SignedFields<'a> {
    device_pk: [u8; 32],
    suite_id: &'a str,
    claims: &'a BTreeMap<String, Value>,
    issuer_key_version: i32,
    issued_at: i64,
    expires_at: i64,
}

/// Constructs the exact bytes `broauth-server::credential::issue_credential`
/// signs. No I/O, no async, no shared state.
///
/// # Security invariant (caller's obligation, not this function's)
///
/// This function performs **no authorization check of any kind** - it
/// canonicalizes and encodes exactly the fields it is given, and whatever
/// it returns will be handed to a real FROST signing ceremony that
/// produces a genuinely, correctly valid signature over it. In particular
/// `claims` MUST already be authorized for the caller it names before it
/// ever reaches this function: `broauth-server`'s `admin::AdminSession`
/// treats `claims["role"] == "admin"` (plus `claims["admin_id"]` and
/// `claims["jkt"]`) as sufficient proof of admin authority, and this
/// function cannot tell an operator-issued admin credential
/// (`bin/admin-setup.rs`) apart from a self-registered one - both call it
/// identically. A caller that lets an unauthenticated request's own JSON
/// populate `claims` unfiltered mints a real, verifiable admin credential
/// for that request's chooser (`crates/broauth-server/tests/
/// claims_authorization_tests.rs` demonstrates exactly this, end-to-end,
/// against the real HTTP router, before `routes::register::claims_as_map`
/// rejected `role`/`admin_id`/`jkt` - see docs/DESIGN_DELTA.md's
/// coordinator-authorization-review entry for the full account). This is
/// the concrete instance of the abstract risk this crate's module doc
/// comment names: a valid signature proves the bytes were signed
/// correctly, never that they should have been.
pub fn credential_signing_bytes(
    device_pk: [u8; 32],
    suite_id: &str,
    claims: &BTreeMap<String, Value>,
    issuer_key_version: i32,
    issued_at: i64,
    expires_at: i64,
) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&SignedFields {
        device_pk,
        suite_id,
        claims,
        issuer_key_version,
        issued_at,
        expires_at,
    })
}

/// Constructs the exact `header.payload` bytes
/// `broauth-server::id_token::build_id_token` signs. No I/O, no async, no
/// shared state.
///
/// # Security invariant (caller's obligation, not this function's)
///
/// This function performs **no authorization check of any kind**.
/// `user_id` MUST always come from an already-verified
/// `authorization_codes`/session row (see
/// `broauth-server::routes::oidc::token::token`, where it is
/// `code_row.user_id` - a value the server itself wrote when `/authorize`
/// issued the code to an already-cookie-authenticated user, never taken
/// from this request's own client-supplied fields) - this function has no
/// way to check that itself, it only encodes whatever it is given, and
/// whatever it returns will be handed to a real FROST signing ceremony
/// that produces a genuinely, correctly valid signature over it. See
/// `credential_signing_bytes`'s doc comment above for the concrete
/// vulnerability this same class of mistake produced elsewhere in this
/// codebase, and docs/DESIGN_DELTA.md's coordinator-authorization-review
/// entry for the full account of every caller of both functions in this
/// crate.
pub fn id_token_signing_input(
    issuer_url: &str,
    user_id: Uuid,
    client_id: &str,
    issuer_key_version: i32,
    issued_at: i64,
    expires_at: i64,
    nonce: Option<&str>,
) -> Result<String, serde_json::Error> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    let header = json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": issuer_key_version.to_string(),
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

/// `cargo kani -p broauth-signing-input` runs these. Only compiled under
/// Kani's own `--cfg kani` (set automatically by `cargo kani`, never by a
/// normal build/test) - zero effect on the real binary.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// The authorization invariant `docs/AUDIT_NOTES.md`'s "what an
    /// auditor should look at first" section names as hardest to verify by
    /// hand: two different device keys must never produce byte-identical
    /// signed credential fields. If they could, a signature obtained for
    /// one device's credential would be indistinguishable, on the wire,
    /// from a signature over a different device's - a confusion a
    /// compromised or buggy coordinator could exploit without ever
    /// touching FROST itself, and exactly the class of bug "the signature
    /// is valid" cannot rule out on its own.
    ///
    /// Scope, honestly - narrower than the invariant statement above, for
    /// a reason confirmed by direct measurement, not assumed: an earlier
    /// version of this harness made *both* `device_pk` arrays fully
    /// symbolic (all 32 bytes each) and ran CBMC out of memory rather than
    /// converging - `[u8; 32]` serializes as a JSON array of decimal
    /// numbers, and `itoa`'s digit-count branching on 64 independent
    /// symbolic bytes, combined with the output `Vec<u8>`'s
    /// symbolic-length growth/reservation logic, produces a genuinely
    /// intractable state space, not merely a slow one (see
    /// `docs/DESIGN_DELTA.md`'s Kani harness entry for the exact measured
    /// failure). `claims` is held fixed and empty for the same reason:
    /// `serde_json::Value` is an unbounded recursive type bounded model
    /// checking cannot exhaustively explore (see
    /// `docs/NEXT_PHASE_PLAN.md` Question 4's findings on what these tools
    /// can and cannot verify).
    ///
    /// What this harness actually, tractably proves: `pk1` and `pk2` are
    /// identical in every byte except index 0, which is symbolic and
    /// constrained only to differ between them - varying a single byte
    /// position still exercises the real, unmodified `serde_json` encoding
    /// this crate actually signs, and JSON's array encoding serializes
    /// each of the 32 positions by identical, position-independent logic,
    /// so a proof that position 0 cannot collide is structurally
    /// representative of every other position - though only position 0 is
    /// mechanically checked here, not independently reproven for
    /// positions 1-31. Claims-driven collisions remain a
    /// believed-but-not-Kani-proved property (JSON's fixed,
    /// non-attacker-controlled struct field names structurally prevent a
    /// claims value from ever splicing into `device_pk`'s own field; this
    /// is exercised by the existing fuzz targets and integration tests,
    /// not by this harness).
    ///
    /// This proof does not, and cannot, establish that `device_pk` itself
    /// was legitimately authorized before reaching this function - that
    /// remains exactly the caller-discipline burden `docs/AUDIT_NOTES.md`
    /// already names (an auditor tracing every caller of `frost_sign` by
    /// hand). It only proves the encoding introduces no ambiguity once the
    /// inputs are authorized.
    #[kani::proof]
    #[kani::unwind(33)]
    fn credential_signing_bytes_injective_in_device_pk() {
        let base: [u8; 32] = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ];
        let byte0: u8 = kani::any();
        kani::assume(byte0 != base[0]);

        let mut pk2 = base;
        pk2[0] = byte0;

        let claims = BTreeMap::new();
        let bytes1 = credential_signing_bytes(base, "ed25519-frost-v1", &claims, 1, 1_000, 2_000)
            .expect("serializing this fixed, non-recursive shape cannot fail");
        let bytes2 = credential_signing_bytes(pk2, "ed25519-frost-v1", &claims, 1, 1_000, 2_000)
            .expect("serializing this fixed, non-recursive shape cannot fail");

        assert_ne!(bytes1, bytes2);
    }

    /// A second, deliberately cheaper instance of the same authorization
    /// invariant, varying `issuer_key_version` (a scalar `i32`, one
    /// `itoa` call) instead of one byte inside a 32-element array (32
    /// position-by-position `itoa` calls plus the array-serialization
    /// loop, even when only one of the 32 is symbolic). `device_pk` and
    /// `claims` are held fully concrete here. This exists as a
    /// deliberately-scoped-cheaper fallback specifically because
    /// `credential_signing_bytes_injective_in_device_pk` above was, by
    /// direct measurement, slow enough to be impractical to depend on for
    /// routine verification (see `docs/DESIGN_DELTA.md`'s Kani harness
    /// entry for the measured numbers) - this proves the same class of
    /// property (two different authorized-field values can never produce
    /// identical signed output) over a domain CBMC actually converges on
    /// quickly, at the honest cost of covering `issuer_key_version`
    /// rather than `device_pk` specifically.
    #[kani::proof]
    #[kani::unwind(33)]
    fn credential_signing_bytes_injective_in_issuer_key_version() {
        let pk: [u8; 32] = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ];
        let version1: i32 = kani::any();
        let version2: i32 = kani::any();
        kani::assume(version1 != version2);

        let claims = BTreeMap::new();
        let bytes1 =
            credential_signing_bytes(pk, "ed25519-frost-v1", &claims, version1, 1_000, 2_000)
                .expect("serializing this fixed, non-recursive shape cannot fail");
        let bytes2 =
            credential_signing_bytes(pk, "ed25519-frost-v1", &claims, version2, 1_000, 2_000)
                .expect("serializing this fixed, non-recursive shape cannot fail");

        assert_ne!(bytes1, bytes2);
    }

    /// Companion no-panic proof: `device_pk` varies over the same
    /// single-byte-symbolic domain as the injectivity proof above (for the
    /// same measured-intractability reason - a fully symbolic 32-byte
    /// array here has the identical `itoa`/allocation blowup, independent
    /// of the assertion being checked), and every other field is held at
    /// a fixed, concrete value rather than symbolic - `i32`/`i64` are
    /// formatted through the same `itoa`-style decimal machinery
    /// `device_pk`'s bytes are, so a fully symbolic timestamp is exactly
    /// as intractable as a fully symbolic key for the same underlying
    /// reason. This still exercises the real function, not a mock; it
    /// proves the construction doesn't panic for this representative
    /// input shape, not for every input shape.
    #[kani::proof]
    #[kani::unwind(33)]
    fn credential_signing_bytes_never_panics() {
        let mut pk: [u8; 32] = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ];
        pk[0] = kani::any();
        let claims = BTreeMap::new();

        let _ = credential_signing_bytes(pk, "ed25519-frost-v1", &claims, 1, 1_000, 2_000);
    }

    /// Same authorization invariant, applied to the ID token path, with
    /// the same measured, honest scope reduction as
    /// `credential_signing_bytes_injective_in_device_pk` above: a fully
    /// symbolic `u128` for `user_id` hits the identical `itoa`/allocation
    /// blowup a fully symbolic `[u8; 32]` did (`Uuid::to_string()`
    /// hex-encodes every byte). `user_id` is the one field in
    /// `id_token_signing_input`'s signature that must always come from an
    /// already-verified `authorization_codes` row - this proves two
    /// `user_id`s differing in a single byte can never produce
    /// byte-identical signed input while every other field is held fixed,
    /// representative of any byte position by the same positional-
    /// independence argument as the credential proof above.
    /// `nonce`/`issuer_url`/`client_id` are held at fixed, concrete values
    /// here, not proved collision-free against arbitrary attacker-supplied
    /// content in this pass.
    #[kani::proof]
    #[kani::unwind(17)]
    fn id_token_signing_input_injective_in_user_id() {
        let base: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let byte0: u8 = kani::any();
        kani::assume(byte0 != base[0]);

        let mut other = base;
        other[0] = byte0;

        let user_id1 = Uuid::from_bytes(base);
        let user_id2 = Uuid::from_bytes(other);

        let out1 = id_token_signing_input(
            "https://issuer.example",
            user_id1,
            "client-1",
            1,
            1_000,
            2_000,
            None,
        )
        .expect("serializing this fixed, non-recursive shape cannot fail");
        let out2 = id_token_signing_input(
            "https://issuer.example",
            user_id2,
            "client-1",
            1,
            1_000,
            2_000,
            None,
        )
        .expect("serializing this fixed, non-recursive shape cannot fail");

        assert_ne!(out1, out2);
    }

    /// Companion no-panic proof, same reduced-symbolic-domain reasoning as
    /// `credential_signing_bytes_never_panics`: `user_id` varies over a
    /// single symbolic byte, every other field is fixed and concrete.
    #[kani::proof]
    #[kani::unwind(17)]
    fn id_token_signing_input_never_panics() {
        let mut id_bytes: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        id_bytes[0] = kani::any();
        let user_id = Uuid::from_bytes(id_bytes);

        let _ = id_token_signing_input(
            "https://issuer.example",
            user_id,
            "client-1",
            1,
            1_000,
            2_000,
            None,
        );
    }
}
