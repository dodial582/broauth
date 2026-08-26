#![no_main]

use broauth_server::routes::oidc::AuthorizeParams;
use libfuzzer_sys::fuzz_target;

// `GET /v1/oidc/authorize`'s query string, parsed by axum's `Query<T>`
// extractor - which uses `serde_urlencoded` internally, the same crate
// called directly here - before any authentication or client-registry
// lookup happens. Reachable by anyone who can send a GET request; no
// bearer token, session, or client secret required to reach this parser.
fuzz_target!(|data: &[u8]| {
    if let Ok(query) = std::str::from_utf8(data) {
        let _: Result<AuthorizeParams, _> = serde_urlencoded::from_str(query);
    }
});
