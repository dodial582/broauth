//! Protected resources allowed to call `POST /v1/oidc/introspect`.
//!
//! RFC 7662 §4: "the authorization server MUST require authentication of
//! protected resources that need to access the introspection endpoint and
//! SHOULD require protected resources to be specifically authorized to call
//! the introspection endpoint." Before this module the endpoint accepted any
//! caller (DESIGN_DELTA #175).
//!
//! # The model
//!
//! * **Authentication** is `client_secret_basic` (RFC 6749 §2.3.1): the
//!   resource server sends `Authorization: Basic base64(id ":" secret)`, each
//!   part form-urlencoded first, where `id` is its RFC 8707 resource
//!   identifier - the same string it passes as `resource` when a client asks
//!   for a token meant for it.
//! * **Registration** is by the operator, not over the network: a JSON file
//!   (`BROAUTH_RESOURCE_SERVERS_FILE`, default `$SECRETS_DIR/resource-servers.json`)
//!   listing each resource and the SHA-256 of its secret. Only the hash is
//!   stored. Secrets must be high-entropy random values (32+ random bytes):
//!   an unsalted hash is adequate for those and would not be for passwords.
//! * **Authorization**: an authenticated resource server is told a token is
//!   active only when the token's audience is that resource server. It never
//!   learns anything about a token issued for someone else, or about a
//!   first-party token (whose audience is the issuer).
//! * **Fail closed**: no file means an empty registry, and every introspection
//!   call is refused; a file that does not parse stops the server at startup.
//!
//! # What this does not give you
//!
//! A shared secret is a bearer credential: whoever holds it can introspect as
//! that resource server, and TLS is its only protection in transit. It does
//! not resist replay once leaked. `private_key_jwt` (RFC 7523) or mTLS
//! (RFC 8705) would; neither is implemented.
use std::collections::HashMap;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[derive(Deserialize)]
struct Entry {
    resource: String,
    secret_sha256: String,
}

/// The registered protected resources: resource identifier -> SHA-256 of its
/// secret.
#[derive(Default, Clone)]
pub struct ResourceServerRegistry {
    entries: HashMap<String, [u8; 32]>,
}

impl ResourceServerRegistry {
    /// Parses the registry file's contents. Any malformed entry is an error:
    /// a registry that half-loads would silently lock out, or let in, the
    /// wrong resource server.
    pub fn from_json(json: &str) -> Result<Self, String> {
        let list: Vec<Entry> =
            serde_json::from_str(json).map_err(|e| format!("not a JSON list of entries: {e}"))?;
        let mut entries = HashMap::new();
        for e in list {
            let resource = e.resource.trim().to_string();
            if resource.is_empty() {
                return Err("an entry has an empty `resource`".into());
            }
            let hex = e.secret_sha256.trim().to_ascii_lowercase();
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "`secret_sha256` for {resource} is not 64 hex characters"
                ));
            }
            let mut digest = [0u8; 32];
            for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
                let s = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
                digest[i] = u8::from_str_radix(s, 16).map_err(|e| e.to_string())?;
            }
            if entries.insert(resource.clone(), digest).is_some() {
                return Err(format!("{resource} is listed twice"));
            }
        }
        Ok(Self { entries })
    }

    /// Loads the registry file. `Ok(None)` when the file does not exist - the
    /// caller then runs with an empty registry, which refuses every call.
    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        match std::fs::read_to_string(path) {
            Ok(json) => Self::from_json(&json)
                .map(Some)
                .map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the authenticated resource identifier for an `Authorization`
    /// header value, or `None` for anything else - missing, not Basic, badly
    /// encoded, unknown id, wrong secret. Every rejection is the same `None`.
    ///
    /// The secret's digest is always computed and always compared in
    /// constant time - against a dummy value when the id is unknown - so
    /// response timing does not reveal which resource identifiers exist.
    pub fn authenticate(&self, authorization: Option<&str>) -> Option<String> {
        let (id, secret) = parse_basic(authorization?)?;
        let presented: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
        let (known, expected) = match self.entries.get(&id) {
            Some(d) => (true, *d),
            None => (false, [0u8; 32]),
        };
        let matches: bool = presented.ct_eq(&expected).into();
        (known && matches).then_some(id)
    }
}

/// RFC 6749 §2.3.1 / RFC 7617: `Basic base64(urlencode(id) ":" urlencode(secret))`.
fn parse_basic(header: &str) -> Option<(String, String)> {
    let (scheme, rest) = header.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(rest.trim()).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    let id = form_decode(id)?;
    let secret = form_decode(secret)?;
    (!id.is_empty() && !secret.is_empty()).then_some((id, secret))
}

/// Decodes one application/x-www-form-urlencoded component.
fn form_decode(s: &str) -> Option<String> {
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(format!("x={s}").as_bytes())
        .into_owned()
        .collect();
    match pairs.as_slice() {
        [(k, v)] if k == "x" => Some(v.clone()),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)] // as the integration tests allow it
mod tests {
    use super::*;

    fn registry(resource: &str, secret: &str) -> ResourceServerRegistry {
        let hex: String = Sha256::digest(secret.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        ResourceServerRegistry::from_json(&format!(
            r#"[{{"resource":"{resource}","secret_sha256":"{hex}"}}]"#
        ))
        .expect("a well-formed test registry")
    }

    fn basic(id: &str, secret: &str) -> String {
        let enc = |v: &str| url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
        format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", enc(id), enc(secret)))
        )
    }

    #[test]
    fn correct_credentials_authenticate_as_that_resource() {
        let r = registry("https://api.example.com", "s3cret");
        assert_eq!(
            r.authenticate(Some(&basic("https://api.example.com", "s3cret"))),
            Some("https://api.example.com".to_string())
        );
    }

    #[test]
    fn every_bad_credential_is_refused_identically() {
        let r = registry("https://api.example.com", "s3cret");
        for bad in [
            None,
            Some(String::new()),
            Some("Bearer abc".to_string()),
            Some("Basic !!!not-base64".to_string()),
            Some(format!("Basic {}", STANDARD.encode("no-colon"))),
            Some(basic("https://api.example.com", "wrong")),
            Some(basic("https://other.example.com", "s3cret")),
            Some(basic("", "s3cret")),
            Some(basic("https://api.example.com", "")),
        ] {
            assert_eq!(r.authenticate(bad.as_deref()), None, "accepted {bad:?}");
        }
    }

    #[test]
    fn an_empty_registry_refuses_everyone() {
        let r = ResourceServerRegistry::default();
        assert_eq!(
            r.authenticate(Some(&basic("https://api.example.com", "x"))),
            None
        );
    }

    #[test]
    fn scheme_is_case_insensitive_and_parts_are_form_decoded() {
        let r = registry("https://api.example.com/a b", "p:w+d");
        let h = basic("https://api.example.com/a b", "p:w+d").replacen("Basic", "bAsIc", 1);
        assert_eq!(
            r.authenticate(Some(&h)),
            Some("https://api.example.com/a b".to_string())
        );
    }

    #[test]
    fn malformed_registries_are_rejected_not_half_loaded() {
        for bad in [
            "{}",
            r#"[{"resource":"","secret_sha256":"00"}]"#,
            r#"[{"resource":"a","secret_sha256":"zz"}]"#,
            &format!(
                r#"[{{"resource":"a","secret_sha256":"{0}"}},{{"resource":"a","secret_sha256":"{0}"}}]"#,
                "0".repeat(64)
            ),
        ] {
            assert!(
                ResourceServerRegistry::from_json(bad).is_err(),
                "accepted {bad}"
            );
        }
    }
}
