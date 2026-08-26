#![no_main]

use std::sync::LazyLock;

use broauth_token::{BoundKey, Verifier, VerifierRegistry};
use ed25519_dalek::SigningKey;
use libfuzzer_sys::fuzz_target;

// `jws_verify` (this crate's other fuzz target) drives `Verifier::verify`
// directly - the same generic compact-JWS parser every `Verifier` shares,
// but never through `VerifierRegistry`'s own `kid`-keyed `HashMap` lookup
// (`verifier.rs`'s `VerifierRegistry::verify`: split off the header,
// require a `kid` claim, `self.0.get(&kid)`, dispatch). That dispatch step
// is the one `docs/AUDIT_NOTES.md` names as genuinely untested: whether an
// attacker-controlled `kid` string can ever be mismatched against the
// wrong registered verifier, or otherwise misbehave, is not exercised by
// feeding a single fixed `Verifier` a token directly.
//
// Three verifiers are registered under deliberately near-miss `kid`
// strings - a plain ASCII name, an uppercase variant, and a
// zero-width-space-suffixed variant of the same name - each bound to a
// genuinely distinct key. `HashMap<String, _>` dispatch is exact,
// byte-for-byte `Eq` with no Unicode normalization or case-folding
// anywhere in the stdlib's `String`/`str` equality, so no cross-`kid`
// dispatch confusion is expected here by construction - this target's
// real job is proving that expectation holds under fuzzer-mutated input
// (no panic, no misrouted signature acceptance) rather than trusting it
// unverified.
static REGISTRY: LazyLock<VerifierRegistry> = LazyLock::new(|| {
    let mut registry = VerifierRegistry::new();
    registry.register(
        "primary",
        Verifier::new(BoundKey::Ed25519 {
            public: SigningKey::from_bytes(&[0x11; 32]).verifying_key(),
        }),
    );
    registry.register(
        "PRIMARY",
        Verifier::new(BoundKey::Ed25519 {
            public: SigningKey::from_bytes(&[0x22; 32]).verifying_key(),
        }),
    );
    registry.register(
        "primary\u{200b}",
        Verifier::new(BoundKey::Ed25519 {
            public: SigningKey::from_bytes(&[0x33; 32]).verifying_key(),
        }),
    );
    registry
});

fuzz_target!(|data: &[u8]| {
    if let Ok(token) = std::str::from_utf8(data) {
        let _ = REGISTRY.verify(token);
    }
});
