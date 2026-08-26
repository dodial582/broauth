//! Correctness properties required before this crate is considered done (see
//! the design brief in docs/IMPL_STATUS.md). `rand` 0.8 is a dev-dependency
//! pinned to the exact version opaque-ke itself uses, with the `getrandom`
//! feature enabled to unify with opaque-ke's own (feature-less-by-default)
//! `rand` dependency in the build graph - `opaque_ke::rand::rngs::OsRng`
//! doesn't exist without that feature being on somewhere in the graph (see
//! docs/DESIGN_DELTA.md item 6, corrected from the original plan of avoiding
//! a direct `rand` dependency entirely).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use broauth_opaque::{
    ExportKey, ServerConfig, client_login_finish, client_login_start, client_register_finish,
    client_register_start, server_login_finish, server_login_start, server_register_finish,
    server_register_start,
};
use rand::rngs::OsRng;
use zeroize::ZeroizeOnDrop;

const CREDENTIAL_ID: &[u8] = b"user-1";

/// Runs a full registration under the given server config and returns the
/// resulting record bytes-as-`OpaqueRecord`-plus-export-key.
fn register(config: &ServerConfig, password: &[u8]) -> (broauth_opaque::OpaqueRecord, ExportKey) {
    let mut rng = OsRng;
    let (request, client_state) = client_register_start(&mut rng, password).unwrap();
    let response = server_register_start(config, &request, CREDENTIAL_ID).unwrap();
    let (upload, export_key) =
        client_register_finish(&mut rng, client_state, password, &response).unwrap();
    let record = server_register_finish(&upload).unwrap();
    (record, export_key)
}

#[test]
fn incorrect_password_returns_err_from_login_finish() {
    let config = ServerConfig::generate(&mut OsRng);
    let (record, _export_key) = register(&config, b"correct-horse-battery-staple");

    let mut rng = OsRng;
    let (login_request, client_state) = client_login_start(&mut rng, b"wrong-password").unwrap();
    let (login_response, _server_state) = server_login_start(
        &mut rng,
        &config,
        Some(&record),
        &login_request,
        CREDENTIAL_ID,
    )
    .unwrap();

    let result = client_login_finish(&mut rng, client_state, b"wrong-password", &login_response);
    assert!(
        result.is_err(),
        "login_finish must return Err for an incorrect password"
    );
}

#[test]
fn export_key_is_consistent_across_multiple_correct_logins() {
    let config = ServerConfig::generate(&mut OsRng);
    let password = b"correct-horse-battery-staple";
    let (record, registration_export_key) = register(&config, password);

    let do_login = || -> ExportKey {
        let mut rng = OsRng;
        let (login_request, client_state) = client_login_start(&mut rng, password).unwrap();
        let (login_response, server_state) = server_login_start(
            &mut rng,
            &config,
            Some(&record),
            &login_request,
            CREDENTIAL_ID,
        )
        .unwrap();
        let (finalization, _session_key, export_key) =
            client_login_finish(&mut rng, client_state, password, &login_response).unwrap();
        server_login_finish(server_state, &finalization).unwrap();
        export_key
    };

    let export_key_1 = do_login();
    let export_key_2 = do_login();

    assert_eq!(registration_export_key.as_bytes(), export_key_1.as_bytes());
    assert_eq!(export_key_1.as_bytes(), export_key_2.as_bytes());
}

#[test]
fn opaque_record_display_never_contains_password_bytes() {
    let config = ServerConfig::generate(&mut OsRng);
    let password = b"UNIQUE-MARKER-do-not-leak-9f8a3c";
    let (record, export_key) = register(&config, password);

    let displayed = format!("{record}");
    let password_str = std::str::from_utf8(password).unwrap();
    assert!(
        !displayed.contains(password_str),
        "OpaqueRecord Display output must never contain the password"
    );
    // Also assert the record's actual bytes don't contain the password as a
    // literal substring, which the redacted Display alone wouldn't catch if
    // someone later changed Display to print the raw bytes.
    let record_bytes_as_lossy = String::from_utf8_lossy(record.as_bytes());
    assert!(!record_bytes_as_lossy.contains(password_str));

    // Same check for the export key's Debug output, since it's the other
    // sensitive value this test's flow produces.
    let export_key_debug = format!("{export_key:?}");
    assert!(!export_key_debug.contains(password_str));
}

#[test]
fn export_key_implements_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    // This is a compile-time proof, not a runtime one: the test only compiles
    // if `ExportKey` actually implements `ZeroizeOnDrop`. Attempting to
    // inspect freed memory at runtime to "prove" zeroization would itself be
    // undefined behavior, so this is the correct way to test the property.
    assert_zeroize_on_drop::<ExportKey>();
}

#[test]
fn registration_against_one_server_config_cannot_complete_login_against_a_different_one() {
    let config_a = ServerConfig::generate(&mut OsRng);
    let config_b = ServerConfig::generate(&mut OsRng);
    let password = b"correct-horse-battery-staple";

    let (record, _) = register(&config_a, password);

    let mut rng = OsRng;
    let (login_request, client_state) = client_login_start(&mut rng, password).unwrap();
    // Server-side login steps run against config_b, not the config_a the
    // record was actually created under.
    let (login_response, server_state) = server_login_start(
        &mut rng,
        &config_b,
        Some(&record),
        &login_request,
        CREDENTIAL_ID,
    )
    .unwrap();

    match client_login_finish(&mut rng, client_state, password, &login_response) {
        Err(_) => {} // client-side envelope open failed against the mismatched config - expected
        Ok((finalization, _session_key, _export_key)) => {
            // If the client-side check didn't happen to catch it, the
            // server's own KE3 verification must.
            let result = server_login_finish(server_state, &finalization);
            assert!(
                result.is_err(),
                "login across mismatched server configs must fail somewhere in the flow"
            );
        }
    }
}
