//! Response security headers for the browser-facing surface.
//!
//! `docs/BROWSER_E2E.md` recorded that no `Content-Security-Policy`,
//! `X-Frame-Options`, or `X-Content-Type-Options` header was set anywhere - a
//! real defence-in-depth gap, not a code defect. This closes it.
//!
//! Three headers are set on every response, and cannot break any page:
//! `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
//! `Referrer-Policy: no-referrer` (tokens can ride in query strings on the
//! authorize redirect, so the referrer must never leak cross-origin).
//!
//! A `Content-Security-Policy` is added only to HTML responses - the login
//! page and the admin console. It is the actual control that bounds an XSS
//! payload's reach: the DPoP and OPAQUE keys live in WebAssembly linear memory,
//! which same-origin script *can* read (`docs/AUDIT_NOTES.md` says so plainly),
//! so the defence is to keep hostile script from running at all, not to pretend
//! the memory is unreadable.
//!
//! The policy is derived from the served files, never hand-maintained: each
//! page's single inline `<script type="module">` is hashed (SHA-256, the exact
//! bytes a browser hashes) and allowed by that hash, so the policy cannot drift
//! from the script. `'wasm-unsafe-eval'` is required - without it the browser
//! refuses to compile the WebAssembly module and the whole page dies, the
//! first thing a naive CSP breaks here. Every resource both pages load is
//! same-origin or a `data:` image, so `default-src 'self'` with `img-src data:`
//! and `'unsafe-inline'` styles (inline `style=` attributes and one `<style>`
//! block) is sufficient; there are no external origins to allow.

use std::sync::OnceLock;

use axum::extract::Request;
use axum::http::HeaderValue;
use axum::http::header::{CONTENT_TYPE, HeaderName};
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use sha2::{Digest, Sha256};

const X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");
const X_FRAME_OPTIONS: HeaderName = HeaderName::from_static("x-frame-options");
const REFERRER_POLICY: HeaderName = HeaderName::from_static("referrer-policy");
const CONTENT_SECURITY_POLICY: HeaderName = HeaderName::from_static("content-security-policy");

/// The CSP `sha256-...` source for one page's single inline module script, or
/// `None` if the file has no such script. Public so a test can re-derive it
/// independently of how the middleware assembles the whole policy.
pub fn inline_script_hash(html: &str) -> Option<String> {
    const OPEN: &str = "<script type=\"module\">";
    let start = html.find(OPEN)? + OPEN.len();
    let end = start + html[start..].find("</script>")?;
    let digest = Sha256::digest(&html.as_bytes()[start..end]);
    Some(format!("sha256-{}", BASE64.encode(digest)))
}

/// Builds the Content-Security-Policy from the two served HTML files in `dir`,
/// hashing each page's inline script so the policy admits exactly those and no
/// other inline script. Returns `None` if neither file can be read (e.g. a
/// deployment serving the pages from elsewhere) - the caller then still sets
/// the three static headers, just no CSP.
pub fn content_security_policy(dir: &str) -> Option<String> {
    let mut hashes = Vec::new();
    for page in ["index.html", "admin.html"] {
        if let Ok(html) = std::fs::read_to_string(std::path::Path::new(dir).join(page))
            && let Some(hash) = inline_script_hash(&html)
        {
            hashes.push(format!("'{hash}'"));
        }
    }
    if hashes.is_empty() {
        return None;
    }
    Some(format!(
        "default-src 'self'; \
         script-src 'self' 'wasm-unsafe-eval' {}; \
         style-src 'self' 'unsafe-inline'; \
         img-src 'self' data:; \
         connect-src 'self'; \
         font-src 'self'; \
         base-uri 'none'; \
         frame-ancestors 'none'; \
         form-action 'self'; \
         object-src 'none'",
        hashes.join(" ")
    ))
}

fn csp() -> Option<&'static HeaderValue> {
    static CSP: OnceLock<Option<HeaderValue>> = OnceLock::new();
    CSP.get_or_init(|| {
        let value = content_security_policy(&crate::routes::login_page_dir())?;
        match HeaderValue::from_str(&value) {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!("computed CSP is not a valid header value: {e}");
                None
            }
        }
    })
    .as_ref()
}

/// Sets the three static security headers on every response, and the CSP on
/// HTML responses. Applied as the outermost layer so it covers static assets
/// and error responses alike.
pub async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));

    let is_html = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"));
    if is_html && let Some(policy) = csp() {
        headers.insert(CONTENT_SECURITY_POLICY, policy.clone());
    }
    response
}
