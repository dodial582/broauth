//! Manual, real-OS-process verification of GAP1's actual architecture:
//! genuinely separate `broauth-signer` binaries (own PID, own memory, own
//! filesystem-scoped secrets dir) driven by the real `dkg-setup` operator
//! tool, then a real `broauth-server` binary issuing a credential against
//! them over real HTTP - not Tokio tasks sharing this test binary's own
//! process (that path is already exercised, many times over, by every
//! other test in this crate via `common::spawn_test_issuer`). The
//! credential's signature is independently verified against the real
//! DKG-derived group key `dkg-setup` wrote to disk, using a plain
//! Ed25519 verify - FROST-Ed25519's whole design goal is that the
//! aggregated signature is an ordinary Ed25519 signature, so this needs
//! no FROST-specific verification path.
//!
//! `#[ignore]`d by default: spawns real subprocesses and binds real ports,
//! which is unfriendly to routine parallel `cargo test` runs or sandboxed
//! CI, and reuses `DATABASE_URL` directly (a real, already-migrated
//! database) rather than the ephemeral per-test database `#[sqlx::test]`
//! provides. Run explicitly:
//! `DATABASE_URL=... cargo test --test e2e_real_processes -- --ignored --nocapture`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use age::secrecy::ExposeSecret;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_frost::Identifier;
use broauth_opaque::{client_register_finish, client_register_start};
use broauth_server::frost_config::{SignerPeer, SignersFile};
use rand_core::RngCore;
use serde_json::json;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}

fn workspace_bin(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug")
        .join(name)
}

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_for_port(addr: &str) {
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{addr} never started listening");
}

#[tokio::test]
#[ignore = "spawns real OS processes and binds real ports; run explicitly"]
async fn real_separate_signer_processes_issue_a_verifiable_credential_over_real_http() {
    let root = std::env::temp_dir().join(format!("broauth-e2e-{}", uuid::Uuid::new_v4()));
    let coordinator_secrets = root.join("coordinator-secrets");
    std::fs::create_dir_all(&coordinator_secrets).unwrap();

    let client = reqwest::Client::new();
    let bearer = "e2e-test-bearer-token";
    let ports = [19101u16, 19102, 19103];
    let mut signer_procs = Vec::new();
    let mut peers = Vec::new();

    for (i, port) in ports.iter().enumerate() {
        let id = i as u16 + 1;
        let dir = root.join(format!("signer{id}"));
        std::fs::create_dir_all(&dir).unwrap();
        // Every real process gets its *own* at-rest encryption identity
        // (GAP2) - compromising one signer's on-disk ciphertext without
        // also compromising that specific signer's key/env var must
        // reveal nothing.
        let signer_identity = age::x25519::Identity::generate().to_string();
        let child = Command::new(workspace_bin("broauth-signer"))
            .env("SIGNER_IDENTIFIER", id.to_string())
            .env("SIGNER_MAX_SIGNERS", "3")
            .env("SIGNER_MIN_SIGNERS", "2")
            .env("SIGNER_BEARER_TOKEN", bearer)
            .env("SIGNER_SECRETS_DIR", &dir)
            .env("SIGNER_BIND_ADDR", format!("127.0.0.1:{port}"))
            .env("BROAUTH_AGE_IDENTITY", signer_identity.expose_secret())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn real broauth-signer OS process");
        signer_procs.push(KillOnDrop(child));
        peers.push(SignerPeer {
            identifier: Identifier::try_from(id).unwrap(),
            base_url: format!("http://127.0.0.1:{port}"),
            bearer_token: bearer.to_string(),
        });
    }

    for port in &ports {
        wait_for_port(&format!("127.0.0.1:{port}")).await;
    }

    let signers_file = SignersFile {
        min_signers: 2,
        signers: peers,
    };
    std::fs::write(
        coordinator_secrets.join("signers.json"),
        serde_json::to_vec_pretty(&signers_file).unwrap(),
    )
    .unwrap();

    let dkg_status = Command::new(workspace_bin("dkg-setup"))
        .env("SECRETS_DIR", &coordinator_secrets)
        .status()
        .expect("run real dkg-setup binary against real signer processes");
    assert!(
        dkg_status.success(),
        "dkg-setup must succeed against real, separate signer processes"
    );
    assert!(coordinator_secrets.join("issuer-frost.json").exists());

    let database_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must point at a real, already-migrated Postgres for this test");
    let coordinator_port = 19180u16;
    let issuer_url = format!("http://127.0.0.1:{coordinator_port}");
    let coordinator_identity = age::x25519::Identity::generate().to_string();
    let coordinator = Command::new(workspace_bin("broauth-server"))
        .env("DATABASE_URL", &database_url)
        .env("SECRETS_DIR", &coordinator_secrets)
        .env("BIND_ADDR", format!("127.0.0.1:{coordinator_port}"))
        .env("ISSUER_URL", &issuer_url)
        .env("BROAUTH_AGE_IDENTITY", coordinator_identity.expose_secret())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn real broauth-server OS process");
    let _coordinator_guard = KillOnDrop(coordinator);
    wait_for_port(&format!("127.0.0.1:{coordinator_port}")).await;

    // Real client-side OPAQUE registration against the real, separate
    // coordinator process, which in turn talks to the real, separate
    // signer processes for the credential signature.
    let email = format!("e2e-{}@example.com", uuid::Uuid::new_v4());
    let password = b"correct horse battery staple e2e";
    let mut rng = rand::rngs::OsRng;
    let (msg1, client_state) = client_register_start(&mut rng, password).unwrap();

    let start_resp: serde_json::Value = client
        .post(format!("{issuer_url}/v1/auth/register/start"))
        .json(&json!({ "email": email, "opaque_message1": b64(&msg1) }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let registration_id = start_resp["registration_id"].as_str().unwrap();
    let msg2 = unb64(start_resp["opaque_message2"].as_str().unwrap());
    let (msg3, _export_key) =
        client_register_finish(&mut rng, client_state, password, &msg2).unwrap();

    let mut seed = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut seed);
    let device_signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let device_pk = device_signing_key.verifying_key().to_bytes();

    let finish_resp = client
        .post(format!("{issuer_url}/v1/auth/register/finish"))
        .json(&json!({
            "registration_id": registration_id,
            "opaque_message3": b64(&msg3),
            "device_pk": b64(&device_pk),
            "claims": {"role": "e2e-real-process-test"},
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .expect("register/finish against real, separate signer OS processes must succeed");

    let body: serde_json::Value = finish_resp.json().await.unwrap();
    let credential = &body["credential"];
    // `Credential` derives plain `Serialize` with no base64 wrapper on its
    // byte fields, so `issuer_signature`/`device_pk` are JSON arrays of
    // numbers on the wire, not base64 strings - confirmed by inspecting
    // the real response body, not assumed.
    let signature_bytes: Vec<u8> =
        serde_json::from_value(credential["issuer_signature"].clone()).unwrap();

    // Reconstructs the exact byte layout `credential::SignedFields` signs
    // (device_pk, suite_id, claims, issuer_key_version, issued_at,
    // expires_at, in that field order - serde's derived struct
    // serialization is order-preserving regardless of the
    // `preserve_order` feature, which only affects `serde_json::Value`).
    #[derive(serde::Serialize)]
    struct SignedFieldsMirror<'a> {
        device_pk: [u8; 32],
        suite_id: &'a str,
        claims: &'a serde_json::Value,
        issuer_key_version: i32,
        issued_at: i64,
        expires_at: i64,
    }
    let mirror = SignedFieldsMirror {
        device_pk,
        suite_id: "ed25519-frost-v1",
        claims: &credential["claims"],
        issuer_key_version: credential["issuer_key_version"].as_i64().unwrap() as i32,
        issued_at: credential["issued_at"].as_i64().unwrap(),
        expires_at: credential["expires_at"].as_i64().unwrap(),
    };
    let message = serde_json::to_vec(&mirror).unwrap();

    let issuer_frost_file: serde_json::Value = serde_json::from_slice(
        &std::fs::read(coordinator_secrets.join("issuer-frost.json")).unwrap(),
    )
    .unwrap();
    let pkp_bytes = unb64(issuer_frost_file["public_key_package"].as_str().unwrap());
    let pkp = broauth_frost::PublicKeyPackage::deserialize(&pkp_bytes).unwrap();
    let signature = broauth_frost::Signature::deserialize(&signature_bytes).unwrap();

    assert!(
        pkp.verifying_key().verify(&message, &signature).is_ok(),
        "a credential issued by real, separate signer OS processes (via the real dkg-setup \
         ceremony and the real coordinator HTTP orchestration) must verify against the real \
         DKG-derived group key - the whole point of GAP1"
    );

    drop(signer_procs);
    std::fs::remove_dir_all(&root).ok();
}
