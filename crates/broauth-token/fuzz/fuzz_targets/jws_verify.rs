#![no_main]

use std::sync::LazyLock;

use broauth_token::{BoundKey, Verifier};
use ed25519_dalek::SigningKey;
use libfuzzer_sys::fuzz_target;

// A fixed, deterministic (not randomly generated - fuzzing must be
// reproducible run to run) Ed25519 key, built once and reused across every
// fuzz iteration. What's under test here is `Verifier::verify`'s generic
// compact-JWS parsing (`verifier.rs`: segment splitting, base64 decoding,
// header parsing, signature-length handling) - the same parser
// `VerifierRegistry`/every other `Verifier` consumer in this workspace goes
// through, reachable the moment any caller feeds it attacker-controlled
// bytes as a "token".
static VERIFIER: LazyLock<Verifier> = LazyLock::new(|| {
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    Verifier::new(BoundKey::Ed25519 {
        public: signing_key.verifying_key(),
    })
});

fuzz_target!(|data: &[u8]| {
    if let Ok(token) = std::str::from_utf8(data) {
        let _ = VERIFIER.verify(token);
    }
});
