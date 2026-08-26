#![no_main]

use libfuzzer_sys::fuzz_target;

// `server_register_finish` deserializes `RegistrationUpload` from
// `upload_bytes` (`POST /v1/auth/register/finish`'s `opaque_message3`) -
// no server config or prior ceremony state needed to reach the
// deserializer itself, making this the most directly self-contained
// OPAQUE parser to fuzz.
fuzz_target!(|data: &[u8]| {
    let _ = broauth_opaque::server_register_finish(data);
});
