//! `ISSUER_URL` is the issuer's identity: every id_token's `iss`, the
//! discovery document, the `htu` every DPoP proof is checked against, and the
//! `aud` of every first-party access token. A deployment must never come up
//! quietly advertising a default it was not given.
//!
//! Before this, an unset `ISSUER_URL` fell back to `http://localhost:8080`
//! with a warning, so a real deployment that forgot it served a wrong issuer
//! identity to every client, and every DPoP proof built for its real URL
//! failed the `htu` check. The value is now required and validated at startup.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use broauth_server::config::resolve_issuer_url;

#[test]
fn an_unset_issuer_url_refuses_to_start_rather_than_defaulting_to_localhost() {
    let err = resolve_issuer_url(None).expect_err("an unset ISSUER_URL must be an error");
    assert!(
        err.contains("ISSUER_URL"),
        "the error must name the variable: {err}"
    );
}

#[test]
fn an_empty_issuer_url_is_the_same_as_unset() {
    assert!(resolve_issuer_url(Some("")).is_err());
    assert!(resolve_issuer_url(Some("   ")).is_err());
}

#[test]
fn an_issuer_url_must_be_an_absolute_http_or_https_url() {
    for bad in [
        "localhost:8080",
        "id.example.com",
        "ftp://id.example.com",
        "https://",
    ] {
        assert!(
            resolve_issuer_url(Some(bad)).is_err(),
            "{bad:?} must be refused"
        );
    }
}

/// OpenID Connect Discovery 1.0 §3: the issuer identifier has no query or
/// fragment component.
#[test]
fn an_issuer_url_must_not_carry_a_query_or_fragment() {
    assert!(resolve_issuer_url(Some("https://id.example.com?x=1")).is_err());
    assert!(resolve_issuer_url(Some("https://id.example.com#frag")).is_err());
}

/// Kept exactly as configured: `iss` is compared as a string by every relying
/// party, so the value an operator set is the value advertised.
#[test]
fn a_valid_issuer_url_is_returned_verbatim() {
    assert_eq!(
        resolve_issuer_url(Some("https://id.example.com")).unwrap(),
        "https://id.example.com"
    );
    assert_eq!(
        resolve_issuer_url(Some("http://localhost:8080")).unwrap(),
        "http://localhost:8080"
    );
    assert_eq!(
        resolve_issuer_url(Some("https://example.com/tenant-a")).unwrap(),
        "https://example.com/tenant-a"
    );
}
