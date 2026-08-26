#![no_main]

use broauth_server::routes::oidc::RegisterClientRequest;
use libfuzzer_sys::fuzz_target;

// `POST /v1/oidc/register`'s JSON body, parsed by axum's `Json<T>`
// extractor (`serde_json` underneath, same crate called directly here).
// Per RFC 7591's own recommended default (`docs/DESIGN_DELTA.md`), this
// endpoint is deliberately open - no bearer token, no prior registration -
// making it the most directly attacker-reachable parser in this crate.
fuzz_target!(|data: &[u8]| {
    let _: Result<RegisterClientRequest, _> = serde_json::from_slice(data);
});
