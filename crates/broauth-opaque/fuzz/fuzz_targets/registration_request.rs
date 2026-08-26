#![no_main]

use std::sync::LazyLock;

use broauth_opaque::ServerConfig;
use libfuzzer_sys::fuzz_target;

// `server_register_start` deserializes `RegistrationRequest` from
// `request_bytes` - the very first OPAQUE message the server parses, sent
// by an entirely unauthenticated client (`POST /v1/auth/register/start`
// has zero preconditions: no prior registration_id, no session, no
// account). `ServerConfig` is built once (its own randomness isn't what's
// under test here - only whether malformed `request_bytes` can crash the
// deserializer/protocol-start path).
static CONFIG: LazyLock<ServerConfig> =
    LazyLock::new(|| ServerConfig::generate(&mut rand::rngs::OsRng));

fuzz_target!(|data: &[u8]| {
    let _ = broauth_opaque::server_register_start(&CONFIG, data, b"fuzz@example.com");
});
