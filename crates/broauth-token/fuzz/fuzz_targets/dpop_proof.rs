#![no_main]

use libfuzzer_sys::fuzz_target;

// `verify_dpop_proof` is the DPoP header/payload/embedded-jwk/signature
// parser (`broauth-token/src/dpop.rs`), reachable from any unauthenticated
// request that carries a `DPoP` header (`broauth-server::dpop::verify_fresh_dpop_proof`
// calls straight into it before any session/auth check runs). It is fully
// self-contained - no external key material needed - so raw fuzz bytes go
// straight in as the token string.
fuzz_target!(|data: &[u8]| {
    if let Ok(token) = std::str::from_utf8(data) {
        let _ = broauth_token::verify_dpop_proof(token);
    }
});
