use axum::Json;
use axum::extract::State;
use serde_json::{Value, json};

use crate::state::AppState;

/// `GET /.well-known/openid-configuration`. Publishes exactly the fields
/// OpenID Connect Discovery 1.0 Section 3 marks REQUIRED (verified against
/// the live spec text, not recalled) - `issuer`, `authorization_endpoint`,
/// `token_endpoint`, `jwks_uri`, `response_types_supported`,
/// `subject_types_supported`, `id_token_signing_alg_values_supported` -
/// plus a handful of RECOMMENDED fields (`userinfo_endpoint`,
/// `scopes_supported`, `grant_types_supported`,
/// `code_challenge_methods_supported`) that cost nothing extra to publish
/// and describe real, already-decided behavior (PKCE-S256-only,
/// `authorization_code` and, since item 7, `refresh_token`).
///
/// `id_token_signing_alg_values_supported: ["EdDSA"]` is a deliberate,
/// documented non-conformance: the spec text says "The algorithm RS256
/// MUST be included." broauth stays Ed25519-only, consistent with the
/// rest of the system's alg-confusion-proof design - see
/// docs/DESIGN_DELTA.md for this phase.
///
/// `registration_endpoint` publishes the real RFC 7591 Dynamic Client
/// Registration endpoint now that one exists - OIDC Discovery lists it as
/// RECOMMENDED once a provider supports it.
///
/// `dpop_signing_alg_values_supported` (RFC 9449 §5.1) is OPTIONAL - the
/// spec text has no MUST/SHALL requiring an AS to publish it or a client
/// to check it before sending a proof. Published anyway now that
/// `broauth-token::dpop::verify_dpop_proof` genuinely accepts both listed
/// algorithms, so a caller who does check it gets an accurate answer.
pub async fn discovery(State(state): State<AppState>) -> Json<Value> {
    let issuer = &state.issuer_url;
    // Release blocker B4: additive, opt-in RS256 (docs/DESIGN_DELTA.md,
    // `rsa_signing`'s own module doc comment). `["EdDSA"]` alone remains
    // the documented non-conformance (item 33) whenever
    // `BROAUTH_SIGNING_ALG` is unset/`"EdDSA"`; `RS256` is only ever added
    // to this list, never substituted in place of `EdDSA`.
    let mut id_token_signing_alg_values_supported = vec!["EdDSA"];
    if state.issuer.rsa_signing_key.is_some() {
        id_token_signing_alg_values_supported.push("RS256");
    }
    let mut metadata = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/v1/oidc/authorize"),
        "token_endpoint": format!("{issuer}/v1/oidc/token"),
        "userinfo_endpoint": format!("{issuer}/v1/oidc/userinfo"),
        // RFC 7662. A resource server needs this to resolve an opaque
        // access token to the `cnf.jkt` it must check the DPoP proof
        // against; without it that check cannot be performed at all.
        "introspection_endpoint": format!("{issuer}/v1/oidc/introspect"),
        // RFC 8414 §2; RFC 7662 §4 requires protected resources to authenticate.
        "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "registration_endpoint": format!("{issuer}/v1/oidc/register"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": id_token_signing_alg_values_supported,
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "scopes_supported": ["openid"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        // All three spellings this server genuinely accepts, not a subset.
        // `Ed25519` (RFC 9864) is the fully-specified identifier that
        // deprecates the polymorphic `EdDSA` (RFC 8037), and it is what real
        // clients emit - `oauth4webapi`, under `openid-client`, puts
        // `alg: "Ed25519"` in the header even when asked for `EdDSA`.
        // Advertising only `EdDSA` described this server inaccurately.
        "dpop_signing_alg_values_supported": ["EdDSA", "Ed25519", "ES256"],
    });
    // RFC 7009 §2 forbids publishing an HTTP revocation URI. Loopback HTTP
    // fixtures invoke the handler explicitly and do not claim TLS conformance.
    //
    // This is the endpoint a CLIENT uses to revoke a token it holds, and the
    // only one that works for a token carrying an audience (RFC 8707
    // `resource`): `POST /v1/token/revoke` answers 401 for such a token by
    // design, because `AuthenticatedSession` refuses a session minted for
    // someone else's API. See routes/session.rs and docs/OPERATIONS.md.
    if issuer.starts_with("https://") {
        metadata["revocation_endpoint"] = json!(format!("{issuer}/v1/oidc/revoke"));
        metadata["revocation_endpoint_auth_methods_supported"] =
            json!(["none", "client_secret_basic", "client_secret_post"]);
    }
    Json(metadata)
}
