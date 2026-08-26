#![no_main]

use std::sync::LazyLock;

use broauth_opaque::{ServerConfig, client_login_start, server_login_finish, server_login_start};
use libfuzzer_sys::fuzz_target;

// `server_login_finish` (step 4 of 4, server side) deserializes
// `CredentialFinalization` from `finalization_bytes` - the one OPAQUE
// message the other three targets in this crate (`registration_request`,
// `registration_upload`, `credential_request`) leave unfuzzed, per
// docs/AUDIT_NOTES.md's own consolidated gap list: unlike those three,
// reaching it requires a prior, successful `server_login_start` call to
// produce a real `ServerLoginState` first. `CredentialFinalization` isn't
// even part of this crate's public API (an internal `opaque-ke` type
// `login.rs` deserializes, never re-exported), so there is no way to fuzz
// its parser except by going through the real `server_login_finish`
// wrapper - exactly the path every real caller uses.
//
// `ServerLoginState` is consumed by value on every call (the underlying
// `opaque_ke::ServerLogin::finish` takes `self`), so a fresh one is minted
// for every fuzz iteration rather than reused. `CONFIG` and
// `LOGIN_REQUEST_BYTES` are fixed and built once - only the second OPAQUE
// round trip (the finalization message) is attacker-controlled here, which
// is this code path's real shape: a forged first-round request would fail
// inside `server_login_start` itself, already covered by the
// `credential_request` target. `record: None` (the anti-enumeration "no
// such account" path, the same choice `credential_request`'s target makes)
// keeps this target independent of any registration state.
static CONFIG: LazyLock<ServerConfig> =
    LazyLock::new(|| ServerConfig::generate(&mut rand::rngs::OsRng));

static LOGIN_REQUEST_BYTES: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut rng = rand::rngs::OsRng;
    let (request_bytes, _client_state) =
        client_login_start(&mut rng, b"fuzz-password").expect("fixed real client_login_start");
    request_bytes
});

fuzz_target!(|data: &[u8]| {
    let mut rng = rand::rngs::OsRng;
    let Ok((_response_bytes, state)) = server_login_start(
        &mut rng,
        &CONFIG,
        None,
        &LOGIN_REQUEST_BYTES,
        b"fuzz@example.com",
    ) else {
        return;
    };
    let _ = server_login_finish(state, data);
});
