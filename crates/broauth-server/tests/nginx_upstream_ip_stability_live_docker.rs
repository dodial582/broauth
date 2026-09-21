//! Live-Docker regression test for a real defect discovered during the
//! release-candidate final verification pass: `docker/nginx/nginx.conf`'s
//! `upstream {}` block (the connection-churn fix, `DESIGN_DELTA.md` item
//! 126) resolves `broauth-server`'s hostname to an IP once, at nginx's own
//! startup, then pools/reuses connections to that IP via `keepalive`.
//! Docker's IPAM does not guarantee `broauth-server` keeps the same IP
//! across a `--force-recreate` - live-reproduced during a key-rotation
//! drill: `172.18.0.6` -> `172.18.0.4`, with nginx never told to
//! re-resolve, causing every proxied request to fail with a real `502`
//! (`connect() failed (111: Connection refused)` to the stale IP, in
//! nginx's own error log) until nginx was separately reloaded or
//! recreated.
//!
//! Fixed by pinning `broauth-server`'s IP in `docker-compose.proxy.yml`
//! (`networks.default.ipv4_address: 172.18.0.101`), the same pattern
//! already used for nginx's own address (there, for `TRUSTED_PROXY_IPS`'s
//! benefit). This test proves the fix holds under the exact scenario that
//! broke before: restart broauth-server together with other containers on
//! the same network, leave nginx untouched, confirm the proxy still
//! works.
//!
//! Live-reproduced during this test's own red-verification: recreating
//! `broauth-server` in complete isolation (nothing else on the network
//! touched) did NOT reliably change its IP - Docker's IPAM handed back the
//! same address every time in that narrower case. The IP only actually
//! moved when multiple containers on the same bridge network restarted
//! together (`docker compose restart signer1 signer2 signer3
//! broauth-server`, a perfectly realistic op - e.g. after an image
//! update touching several services at once): `broauth-server` went
//! `172.18.0.4` -> `172.18.0.3` while `signer3` took `.4` instead, and
//! nginx (untouched) then genuinely 502'd. This test restarts the full
//! signer set alongside broauth-server for exactly this reason - a
//! solo-recreate version of this test would have passed against the
//! unpinned config and proven nothing.
//!
//! Requires the real proxy stack: `docker compose -f docker-compose.yml
//! -f docker-compose.proxy.yml up --wait --build`.
//!
//! Run explicitly:
//! `cargo test --test nginx_upstream_ip_stability_live_docker -- --ignored --nocapture`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

const BASE: &str = "https://localhost:8443";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn tls_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
}

fn docker_compose(args: &[&str]) -> std::process::Output {
    let mut full_args = vec![
        "compose",
        "-f",
        "docker-compose.yml",
        "-f",
        "docker-compose.proxy.yml",
    ];
    full_args.extend_from_slice(args);
    std::process::Command::new("docker")
        .args(&full_args)
        .current_dir(workspace_root())
        .output()
        .expect("failed to run docker compose")
}

fn broauth_server_ip() -> String {
    let out = std::process::Command::new("docker")
        .args([
            "inspect",
            "broauth-broauth-server-1",
            "--format",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        ])
        .output()
        .expect("failed to run docker inspect");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[tokio::test]
#[ignore = "live: requires the nginx proxy stack (docker-compose.yml + docker-compose.proxy.yml) at https://localhost:8443; restarts the signers and broauth-server"]
async fn broauth_server_ip_stays_pinned_across_a_multi_container_restart() {
    let client = tls_client();

    let before = client
        .get(format!("{BASE}/.well-known/openid-configuration"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        before.status(),
        reqwest::StatusCode::OK,
        "must start healthy through the proxy before touching broauth-server"
    );
    let ip_before = broauth_server_ip();
    assert!(!ip_before.is_empty(), "must observe an IP before recreate");

    // The exact failure trigger, live-confirmed during this test's own
    // red-verification: restart broauth-server ALONGSIDE other containers
    // on the same network (a solo restart of broauth-server did not
    // reliably move its IP). nginx itself is deliberately left untouched.
    let recreate = docker_compose(&["restart", "signer1", "signer2", "signer3", "broauth-server"]);
    assert!(
        recreate.status.success(),
        "docker compose restart signer1 signer2 signer3 broauth-server failed: {}",
        String::from_utf8_lossy(&recreate.stderr)
    );
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;

    let ip_after = broauth_server_ip();
    assert_eq!(
        ip_before, ip_after,
        "broauth-server's IP must be pinned (docker-compose.proxy.yml ipv4_address) and stable \
         across a recreate - got {ip_before} before, {ip_after} after"
    );

    let after = client
        .get(format!("{BASE}/.well-known/openid-configuration"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        after.status(),
        reqwest::StatusCode::OK,
        "nginx (never touched) must still successfully reach broauth-server after its recreate - \
         a non-200 here means nginx's cached upstream resolution went stale"
    );

    let jwks = client
        .get(format!("{BASE}/.well-known/jwks.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        jwks.status(),
        reqwest::StatusCode::OK,
        "jwks must also still be reachable through the untouched nginx"
    );

    println!(
        "broauth-server IP stable across recreate ({ip_before} -> {ip_after}), proxy still \
         reaches it with no nginx reload"
    );
}
