use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_frost::{Identifier, SignatureShare, SigningCommitments, SigningPackage};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::config::IssuerConfig;
use crate::error::ServerError;

const CREDENTIAL_LIFETIME_SECONDS: i64 = 3600;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn unb64(s: &str) -> Result<Vec<u8>, ServerError> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| ServerError::Internal(format!("invalid base64 from signer: {e}")))
}

/// Mirrors `broauth-cli`'s `Credential` shape (docs/DESIGN_DELTA.md already
/// documents why claims are a `BTreeMap`, not a `HashMap`: signature
/// reproducibility requires stable iteration order). Unlike the CLI, this is
/// never persisted whole - `CredentialRepository::create` writes its fields
/// individually - but the same struct is still what `register/finish`
/// returns to the client, so the wire shape and the signed shape stay
/// identical by construction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub device_pk: [u8; 32],
    pub suite_id: String,
    pub claims: BTreeMap<String, Value>,
    pub issuer_key_version: i32,
    pub issued_at: i64,
    pub expires_at: i64,
    pub issuer_signature: Vec<u8>,
}

/// Signs a new credential with the issuer's group key, held by real,
/// separate `broauth-signer` processes (`docs/AUDIT_NOTES.md`'s closed
/// architectural gap) - unlike `broauth-cli`, which ran a fresh keygen per
/// registration (fine for a single-user demo, wrong for a real issuer that
/// must reuse one group key across every registration it ever signs for).
///
/// Thin wrapper over `issue_credential_with_lifetime` at the standard
/// 1-hour session-credential lifetime - see that function for the Phase 3
/// admin-credential case, which needs a deliberately different lifetime.
pub async fn issue_credential(
    issuer: &IssuerConfig,
    http_client: &reqwest::Client,
    device_pk: [u8; 32],
    claims: BTreeMap<String, Value>,
) -> Result<Credential, ServerError> {
    issue_credential_with_lifetime(
        issuer,
        http_client,
        device_pk,
        claims,
        CREDENTIAL_LIFETIME_SECONDS,
    )
    .await
}

/// Real deviation introduced by Phase 3 (docs/NEXT_PHASE_PLAN.md): the
/// admin credential `bin/admin-setup.rs` issues is the same FROST-signed
/// `Credential` shape every user credential is, through this same
/// function, but deliberately does *not* share `issue_credential`'s fixed
/// 1-hour `CREDENTIAL_LIFETIME_SECONDS` - an admin credential is a
/// bootstrap operator artifact issued by hand at setup time, not
/// refreshed by an interactive login flow the way a user session is, so a
/// 1-hour expiry would make it useless within the same session it was
/// generated for. `admin::AdminSession` (the extractor that checks this
/// credential on every admin request) still enforces `expires_at` exactly
/// like any other credential - a longer lifetime is a deliberate
/// usability/exposure tradeoff for a small number of operator-held
/// credentials, not an exemption from expiry checking.
pub async fn issue_credential_with_lifetime(
    issuer: &IssuerConfig,
    http_client: &reqwest::Client,
    device_pk: [u8; 32],
    claims: BTreeMap<String, Value>,
    lifetime_seconds: i64,
) -> Result<Credential, ServerError> {
    let issued_at = Utc::now();
    let expires_at = issued_at + chrono::Duration::seconds(lifetime_seconds);

    let message = broauth_signing_input::credential_signing_bytes(
        device_pk,
        "ed25519-frost-v1",
        &claims,
        issuer.issuer_key_version,
        issued_at.timestamp(),
        expires_at.timestamp(),
    )?;
    let issuer_signature = frost_sign(issuer, http_client, &message).await?;

    Ok(Credential {
        device_pk,
        suite_id: "ed25519-frost-v1".to_string(),
        claims,
        issuer_key_version: issuer.issuer_key_version,
        issued_at: issued_at.timestamp(),
        expires_at: expires_at.timestamp(),
        issuer_signature,
    })
}

/// Verifies a presented `Credential`'s `issuer_signature` against the
/// issuer's real FROST group public key - the same canonical byte
/// construction (`broauth_signing_input::credential_signing_bytes`)
/// `issue_credential_with_lifetime` signs, run in reverse. Used by
/// `admin::AdminSession` to check a presented admin credential is
/// genuine; any future third-party Credential Verifier
/// (`docs/SYSTEM_ARCHITECTURE.md`) would perform exactly this same check.
pub fn verify_credential(
    issuer: &IssuerConfig,
    credential: &Credential,
) -> Result<(), ServerError> {
    let message = broauth_signing_input::credential_signing_bytes(
        credential.device_pk,
        &credential.suite_id,
        &credential.claims,
        credential.issuer_key_version,
        credential.issued_at,
        credential.expires_at,
    )?;
    let signature = broauth_frost::Signature::deserialize(&credential.issuer_signature)
        .map_err(broauth_frost::FrostError::from)?;
    let group_key =
        broauth_frost::GroupPublicKey::from_public_key_package(&issuer.frost_public_key_package);
    group_key.verify(&message, &signature)?;
    Ok(())
}

#[derive(Serialize)]
struct SignRound1Body {
    ceremony_id: Uuid,
}

#[derive(Deserialize)]
struct SignRound1Reply {
    commitments: String,
}

#[derive(Serialize)]
struct SignRound2Body {
    ceremony_id: Uuid,
    signing_package: String,
}

#[derive(Deserialize)]
struct SignRound2Reply {
    signature_share: String,
}

/// Hard ceiling on every coordinator-to-signer HTTP request, end to end:
/// connect, send, and reading the whole response.
///
/// `reqwest::Client::new()` has no timeout at all. A signer that accepts the
/// TCP connection and then never answers - a hung process, a black-holed
/// route, or a hostile signer - held every request that needed a signature
/// forever: registration, login-adjacent credential issuance, recovery, and
/// every token and ID token. Those requests pile up without bound, which is a
/// denial of service needing no credentials.
///
/// With the ceiling, a hung signer costs one request at most this long, and
/// in round 1 that is recoverable: `frost_sign_ceremony` treats the timeout
/// like any unreachable signer and fails over to a spare. Round 1 and round 2
/// are single small JSON exchanges measured in milliseconds, so five seconds
/// is generous for a healthy signer and short for a dead one. Requests that
/// set their own `RequestBuilder::timeout` (the signer health check) keep it.
pub const SIGNER_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The HTTP client the coordinator uses for every signer call, bounded by
/// [`SIGNER_REQUEST_TIMEOUT`]. Build this once at startup and share it.
pub fn signer_http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(SIGNER_REQUEST_TIMEOUT)
        .build()
}

/// Orchestrates a real, two-round FROST signing ceremony against real,
/// separate `broauth-signer` processes over HTTP - `min_signers` of
/// whichever configured signers actually answer round1, tried in list
/// order with failover onto any spare beyond `min_signers` (see
/// `frost_sign_ceremony`'s own doc comment) - this coordinator never
/// holds, and never reconstructs, a complete key share. `aggregate()`
/// runs locally because it only needs public commitments, public shares,
/// and the public `PublicKeyPackage` - never a private share - exactly as
/// it always has.
///
/// Used by both credential issuance and OIDC ID token signing
/// (`id_token::build_id_token`) so the highest-value token in the whole
/// OIDC flow gets the same real threshold-signing property every issued
/// credential already has.
pub(crate) async fn frost_sign(
    issuer: &IssuerConfig,
    http_client: &reqwest::Client,
    message: &[u8],
) -> Result<Vec<u8>, ServerError> {
    // `signer_latency_seconds` (docs/RUNBOOK.md): the entire two-round
    // ceremony below, timed as one unit and observed regardless of outcome -
    // see `metrics::SIGNER_LATENCY_SECONDS`'s own doc comment for why a
    // failed/slow ceremony is deliberately included, not filtered out.
    let start = std::time::Instant::now();
    let result = frost_sign_ceremony(issuer, http_client, message).await;
    crate::metrics::SIGNER_LATENCY_SECONDS.observe(start.elapsed().as_secs_f64());
    // Real finding (`docs/OPERATIONS_VERIFICATION.md`), Phase 11's fix: a
    // failed ceremony (quorum loss, an unreachable signer, a network
    // fault) previously produced zero log output anywhere - `/health` and
    // `signer_latency_seconds` both stay silent on a *rejected* request,
    // and this was the one call site every credential/id-token signing
    // path shares, so instrumenting it here covers both. Never logs
    // `message` (the signing input) - not itself secret material, but not
    // needed to diagnose "the ceremony failed," and this codebase's own
    // standing rule is to log only what's needed, not everything
    // available.
    if let Err(ref e) = result {
        tracing::error!(
            event = "signer_failure",
            reason = %e,
            "FROST signing ceremony failed"
        );
    }
    result
}

async fn frost_sign_ceremony(
    issuer: &IssuerConfig,
    http_client: &reqwest::Client,
    message: &[u8],
) -> Result<Vec<u8>, ServerError> {
    // Round-2 failover. A signer that committed in round 1 and then cannot be
    // reached (or errors) in round 2 used to abort the whole ceremony even
    // when a spare signer could have completed it. Now it is excluded and a
    // brand-new ceremony runs over the remaining signers.
    //
    // A NEW ceremony, never a patched one: the failed attempt's signing
    // package commits to the failed signer's nonce, so it cannot be finished
    // without that signer, and re-using any participant's round-1 nonce in a
    // different package would leak its key share. Each attempt draws a fresh
    // `ceremony_id`, so every signer draws fresh nonces; a share released for
    // an abandoned package reveals nothing, since its nonce is never used again.
    //
    // Terminates: every retry excludes one more signer, and once fewer than
    // `min_signers` remain the round-1 quorum check returns an error.
    // Only transport and HTTP-status failures are retried. A malformed reply
    // or an invalid share is a Byzantine signer, not an unavailable one, and
    // still fails the ceremony outright.
    let mut excluded: Vec<Identifier> = Vec::new();
    loop {
        match frost_sign_attempt(issuer, http_client, message, &excluded).await? {
            SignAttempt::Signed(signature) => return Ok(signature),
            SignAttempt::Round2Unavailable { identifier, error } => {
                tracing::warn!(
                    event = "signer_round2_failover",
                    reason = %error,
                    excluded_so_far = excluded.len() + 1,
                    "signer failed round 2; restarting the ceremony without it"
                );
                excluded.push(identifier);
            }
        }
    }
}

enum SignAttempt {
    Signed(Vec<u8>),
    Round2Unavailable {
        identifier: Identifier,
        error: String,
    },
}

async fn frost_sign_attempt(
    issuer: &IssuerConfig,
    http_client: &reqwest::Client,
    message: &[u8],
    excluded: &[Identifier],
) -> Result<SignAttempt, ServerError> {
    let ceremony_id = Uuid::new_v4();

    // Real failover, not a fixed prefix (docs/DESIGN_DELTA.md's entry on
    // this, closing part of docs/AUDIT_NOTES.md's "no retry/failover
    // logic" gap): try every configured signer in list order, skip one
    // that's actually unreachable or erroring at round1, and stop as soon
    // as `min_signers` have produced a real commitment - a spare signer
    // configured beyond `min_signers` is genuinely used when one of the
    // others is down, not just present on paper. A signer that responds
    // but with a wrong/malicious share is a different failure mode
    // (Byzantine, not unreachable) and is deliberately never skipped here
    // - it stays a participant and is caught by `aggregate()`'s own
    // signature verification below, exactly as `docs/AUDIT_NOTES.md`'s
    // Byzantine-signer tests already rely on. A signer that answers round1
    // but fails round2 is handled by `frost_sign_ceremony`'s retry.
    let mut commitments_map: BTreeMap<Identifier, SigningCommitments> = BTreeMap::new();
    let mut participants: Vec<&crate::frost_config::SignerPeer> =
        Vec::with_capacity(issuer.min_signers as usize);
    let mut unreachable_count = 0usize;
    for signer in issuer
        .signers
        .iter()
        .filter(|s| !excluded.contains(&s.identifier))
    {
        if participants.len() == issuer.min_signers as usize {
            break;
        }
        let attempt = http_client
            .post(format!("{}/sign/round1", signer.base_url))
            .bearer_auth(&signer.bearer_token)
            .json(&SignRound1Body { ceremony_id })
            .send()
            .await
            .and_then(reqwest::Response::error_for_status);
        let response = match attempt {
            Ok(response) => response,
            Err(_) => {
                unreachable_count += 1;
                continue;
            }
        };
        let reply: SignRound1Reply = response
            .json()
            .await
            .map_err(|e| ServerError::Internal(format!("signer round1 malformed response: {e}")))?;
        let commitment = SigningCommitments::deserialize(&unb64(&reply.commitments)?)
            .map_err(broauth_frost::FrostError::from)?;
        commitments_map.insert(signer.identifier, commitment);
        participants.push(signer);
    }
    if participants.len() < issuer.min_signers as usize {
        return Err(ServerError::Internal(format!(
            "only {} of {} required signers reachable for round1 \
             ({unreachable_count} unreachable, {} excluded after failing round2)",
            participants.len(),
            issuer.min_signers,
            excluded.len()
        )));
    }

    let signing_package = SigningPackage::new(commitments_map, message);
    let signing_package_b64 = b64(&signing_package
        .serialize()
        .map_err(broauth_frost::FrostError::from)?);

    let mut signature_shares: BTreeMap<Identifier, SignatureShare> = BTreeMap::new();
    for signer in &participants {
        let delivered = http_client
            .post(format!("{}/sign/round2", signer.base_url))
            .bearer_auth(&signer.bearer_token)
            .json(&SignRound2Body {
                ceremony_id,
                signing_package: signing_package_b64.clone(),
            })
            .send()
            .await
            .and_then(reqwest::Response::error_for_status);
        let response = match delivered {
            Ok(response) => response,
            Err(e) => {
                return Ok(SignAttempt::Round2Unavailable {
                    identifier: signer.identifier,
                    error: e.to_string(),
                });
            }
        };
        let reply: SignRound2Reply = response
            .json()
            .await
            .map_err(|e| ServerError::Internal(format!("signer round2 malformed response: {e}")))?;
        let share = SignatureShare::deserialize(&unb64(&reply.signature_share)?)
            .map_err(broauth_frost::FrostError::from)?;
        signature_shares.insert(signer.identifier, share);
    }

    let signature = broauth_frost::aggregate(
        &signing_package,
        &signature_shares,
        &issuer.frost_public_key_package,
    )?;
    Ok(SignAttempt::Signed(
        signature
            .serialize()
            .map_err(broauth_frost::FrostError::from)?,
    ))
}

/// Infallible in practice: `credential.expires_at` was produced moments
/// earlier in `issue_credential` as `Utc::now() + a fixed offset`, which is
/// always in `DateTime<Utc>`'s representable range. `unwrap_or(Utc::now())`
/// would be worse here, not safer - it would silently substitute a wrong
/// expiry instead of surfacing the impossible case loudly.
#[allow(clippy::expect_used)]
pub fn credential_expires_at(credential: &Credential) -> DateTime<Utc> {
    DateTime::from_timestamp(credential.expires_at, 0).expect("expires_at is always in range")
}
