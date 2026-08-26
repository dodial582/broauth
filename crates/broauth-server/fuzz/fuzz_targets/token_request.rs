#![no_main]

use broauth_server::routes::oidc::TokenRequest;
use libfuzzer_sys::fuzz_target;

// `POST /v1/oidc/token`'s form body, parsed by axum's `Form<T>` extractor
// (`serde_urlencoded` under the hood, same crate called directly here).
// Reachable before any client-secret/PKCE/DPoP check runs - the very first
// thing this handler does with attacker-controlled bytes.
fuzz_target!(|data: &[u8]| {
    let _: Result<TokenRequest, _> = serde_urlencoded::from_bytes(data);
});
