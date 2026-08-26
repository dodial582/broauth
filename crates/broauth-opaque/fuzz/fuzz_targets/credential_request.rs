#![no_main]

use std::sync::LazyLock;

use broauth_opaque::ServerConfig;
use libfuzzer_sys::fuzz_target;

// `server_login_start` deserializes `CredentialRequest` from
// `request_bytes` (`POST /v1/auth/login/start`'s `opaque_message1`) -
// again zero preconditions, and exercised here with `record: None` (the
// anti-enumeration "no such account" path every unauthenticated login
// attempt against a nonexistent account takes), the same real code path
// `broauth-server::routes::login::login_start` always uses regardless of
// whether the account exists.
static CONFIG: LazyLock<ServerConfig> =
    LazyLock::new(|| ServerConfig::generate(&mut rand::rngs::OsRng));

fuzz_target!(|data: &[u8]| {
    let mut rng = rand::rngs::OsRng;
    let _ = broauth_opaque::server_login_start(&mut rng, &CONFIG, None, data, b"fuzz@example.com");
});
