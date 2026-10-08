use std::sync::Arc;

use sqlx::PgPool;

use crate::config::IssuerConfig;

/// The revocation feed's rewind detector: how far the feed has got, and
/// whether it has ever gone backwards.
///
/// Three fields, because they answer different questions and only one of
/// them can heal. `highest` keeps rising in normal operation. `rewound` is a
/// one-way latch: once the feed has been seen to move backwards, every
/// subsequent request must keep failing even after new events push the
/// sequence back above the old mark, because the events the restore
/// destroyed are still destroyed - a feed that healed itself would serve a
/// window with a hole in it and the consumer would never know. It clears
/// only on restart, and a restart runs
/// `repository::grants::ensure_feed_not_rewound`, which refuses unless the
/// operator rotated the generation. `durable` is the copy on disk, which is
/// the only one the NEXT process can read.
#[derive(Default, Debug)]
pub struct FeedMark {
    /// Highest `sequence_number` this process has ever served.
    pub highest: std::sync::atomic::AtomicI64,
    /// Set once the feed has been observed below `highest`. Never cleared.
    pub rewound: std::sync::atomic::AtomicBool,
    /// `None` when the feed is disabled, and in test fixtures: there is then
    /// nothing to persist to. The mutex is held only across the write, never
    /// across an await.
    pub durable: std::sync::Mutex<Option<DurableMark>>,
}

/// Where the high-water mark is written, and the highest value written there.
#[derive(Debug)]
pub struct DurableMark {
    pub path: std::path::PathBuf,
    pub written: i64,
}

/// Write the mark and return only once the bytes are durable.
///
/// `sync_data` is the difference between surviving the PROCESS dying and
/// surviving the HOST dying. Measured on the coordinator's own secrets volume
/// (2000 8-byte writes, `dd`): buffered `write(2)` ~2.0us, `write`+`O_DSYNC`
/// ~300us. A plain write already survives `kill -9`, because the page cache
/// outlives the process - but a host that loses power is a common REASON to
/// restore from backup, which is exactly when this mark has to be right, so
/// the 300us is paid.
pub fn write_mark(path: &std::path::Path, value: i64) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    writeln!(f, "{value}")?;
    f.sync_data()
}

impl FeedMark {
    /// Make `served` durable BEFORE the caller serves it.
    ///
    /// The periodic flush this replaces left a window: a coordinator killed
    /// within it had served sequence numbers that no longer existed on disk,
    /// so a restore to a point inside that window was not caught at the next
    /// start. Writing through on the request path closes it by construction -
    /// nothing is disclosed to a consumer before the mark that would detect
    /// its loss is on disk.
    ///
    /// Writes only when the mark actually advances, so an idle feed and a
    /// feed being polled by many consumers at the same maximum both cost
    /// nothing. Returns `Ok(true)` if it wrote.
    pub fn persist_through(&self, served: i64) -> Result<bool, String> {
        // A poisoned mutex here means a previous writer panicked mid-write;
        // the value is still a plain i64 and the next write truncates, so
        // recovering is strictly better than refusing to serve the feed.
        let mut guard = self.durable.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mark) = guard.as_mut() else {
            return Ok(false);
        };
        if served <= mark.written {
            return Ok(false);
        }
        write_mark(&mark.path, served).map_err(|e| format!("{}: {e}", mark.path.display()))?;
        mark.written = served;
        Ok(true)
    }
}

/// Shared application state. `Clone` is cheap - every field is either
/// `Arc`-wrapped, a plain small `String`, or (for `PgPool`) already
/// internally reference-counted.
///
/// Previously also carried `jti_cache: Arc<JtiReplayCache>` and
/// `flow: Arc<FlowCorrelation>` - both in-process state, both removed
/// (docs/DESIGN_DELTA.md has the full account). DPoP replay protection
/// and registration/login flow correlation are now `repository::JtiReplayRepository`/
/// `repository::FlowCorrelationRepository`, backed by `pool` below like
/// every other piece of durable state in this crate - a real fix for a
/// real multi-instance gap `docs/AUDIT_NOTES.md`'s consolidated list
/// named explicitly, not a cosmetic rename.
#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub issuer: Arc<IssuerConfig>,
    /// This deployment's OIDC `issuer` identifier (an absolute https/http
    /// URL, no trailing slash) - the value discovery's own `issuer` field
    /// publishes, and the prefix every other endpoint URL in that document
    /// is built from. New for the OIDC provider surface; nothing in
    /// `IssuerConfig` (cryptographic material only) is the right place for
    /// a deployment-address string like this.
    pub issuer_url: String,
    /// Shared secret gating `GET /v1/oidc/revocations`, from
    /// `BROAUTH_REVOCATION_FEED_TOKEN`. `None` - the default - makes that
    /// route return 404 as though it did not exist, so a deployment that
    /// never asked for the feed does not advertise a capability that
    /// discloses which subjects were revoked and when. See
    /// `routes::oidc::revocations` for why a shared secret is the right
    /// credential here and what it does not give you.
    pub revocation_feed_token: Option<String>,
    /// Highest `sequence_number` this process has ever served from the feed.
    ///
    /// The feed's sequence is monotone in normal operation: events are only
    /// ever appended, and pruning removes the OLDEST, which lowers the
    /// minimum and never the maximum. So a snapshot whose maximum is BELOW a
    /// maximum already served can only mean the database moved backwards
    /// underneath the process - a restore or a rebuild. Holding the mark in
    /// memory costs nothing per request (the feed query already reads
    /// `max(sequence_number)`) and catches a restore that happens while the
    /// coordinator is running, which no startup check can see.
    pub feed_watermark: Arc<FeedMark>,
    /// Protected resources allowed to call `POST /v1/oidc/introspect`
    /// (RFC 7662 §4) - see `resource_servers`. Empty by default, and empty
    /// refuses every introspection call.
    pub resource_servers: Arc<crate::resource_servers::ResourceServerRegistry>,
    /// Shared HTTP client this coordinator uses to reach real, separate
    /// `broauth-signer` processes for every FROST signing ceremony
    /// (`credential::frost_sign`, `id_token::build_id_token`) -
    /// `reqwest::Client` is internally connection-pooled and cheap to
    /// clone, exactly like `PgPool`, so one instance is built at startup
    /// and shared, never rebuilt per request.
    pub http_client: reqwest::Client,
    /// This process's own at-rest encryption identity (`age_identity::load_identity`,
    /// `docs/OPERATIONS.md`) - previously used only inside `config::load`
    /// to decrypt the OPAQUE server config and then dropped. Phase 3
    /// (docs/NEXT_PHASE_PLAN.md) needs it again, live, for TOTP secret
    /// encryption/decryption (`repository::TotpSecretRepository`,
    /// `routes::totp`) - the same "encrypt to yourself" age pattern
    /// `docs/OPERATIONS.md` already documents for the OPAQUE config and
    /// each signer's `KeyPackage`, applied to a third kind of secret.
    pub at_rest_identity: Arc<age::x25519::Identity>,
    /// How stale a DPoP proof's `iat` may be before `dpop::verify_fresh_dpop_proof`
    /// rejects it as no longer fresh - the single source of truth both that
    /// check and `prune::spawn_dpop_jti_prune_task`'s retention window read
    /// (docs/DESIGN_DELTA.md's pruning entry): a `dpop_jti_replay` row older
    /// than this can never again be replayed (the freshness check would
    /// reject it before the database is even consulted), so this is also
    /// exactly how old a row must be before pruning it is safe. Previously a
    /// private `const MAX_PROOF_AGE_SECONDS` inside `dpop.rs` - moved here,
    /// config-driven, specifically so the freshness check and the prune
    /// retention window cannot drift apart into two independently-hardcoded
    /// numbers.
    pub dpop_validity_seconds: i64,
    /// How often `prune::spawn_dpop_jti_prune_task`'s background loop sweeps
    /// `dpop_jti_replay` for rows older than `dpop_validity_seconds`. Purely
    /// an operational cadence knob - unlike `dpop_validity_seconds`, nothing
    /// else in this crate depends on its value for correctness.
    pub dpop_prune_interval_seconds: u64,
    /// Reverse proxies - single addresses or CIDR networks - whose
    /// `X-Forwarded-For` header `rate_limit::resolve_client_ip` is willing to
    /// read for the real client IP a per-client rate-limit bucket is keyed
    /// on. Empty by default (safe-by-default: an arbitrary client cannot
    /// forge this header to land in someone else's bucket or evade its own
    /// budget unless this deployment explicitly names its own proxies here).
    /// `main` builds it with `rate_limit::parse_trusted_proxy_networks`,
    /// which rejects malformed entries and `/0` rather than dropping them.
    pub trusted_proxy_ips: Arc<Vec<ipnet::IpNet>>,
    /// How many appending proxies stand in front of the coordinator
    /// (`TRUSTED_PROXY_HOPS`, default 1): the client is this many entries
    /// from the right of `X-Forwarded-For`. See `rate_limit::resolve_client_ip`.
    pub trusted_proxy_hops: usize,
    /// Origins allowed to make cross-origin browser requests (`fetch`/XHR)
    /// against the bearer/DPoP-authenticated OIDC API surface - full
    /// `scheme://host[:port]` strings, e.g. `https://app.example.com`. Empty
    /// by default (safe-by-default: no origin is cross-origin-readable
    /// until a deployment explicitly names its own RPs), matching
    /// `trusted_proxy_ips` above. This exists for real SPA relying parties
    /// that run the authorization_code+PKCE flow entirely in the browser -
    /// `fetch("<issuer>/v1/oidc/token")`/`userinfo` from the RP's own origin
    /// otherwise fails the browser's CORS check before broauth-server ever
    /// sees the request, regardless of anything this API itself does right.
    /// Cookie-authenticated endpoints (`/v1/oidc/authorize`,
    /// `/v1/oidc/authorize/complete`) are deliberately NOT covered by this -
    /// see `routes::cors_layer`'s own comment for why.
    pub cors_allowed_origins: Arc<Vec<String>>,
    /// The rate-limit values that scale with deployment size - the
    /// service-protection buckets and the per-`client_id` ceiling. See
    /// `rate_limit::RateLimitConfig` for how each default is derived from
    /// `docs/FROST_SCALE_REPORT.md`'s measured demand and capacity, and for
    /// why the per-actor thresholds in that module are deliberately *not*
    /// here: those bound one caller's attack cost, which does not change
    /// because the deployment grew.
    pub rate_limits: crate::rate_limit::RateLimitConfig,
    /// Sandboxed Wasm authorization policy. Compiled once at startup and
    /// shared; `PolicyEngine::default()` is "no policy configured", which
    /// permits everything at this layer (pre-existing behaviour) - see
    /// `crate::policy` for why that is a deployment choice and not a
    /// fail-open.
    pub policy: crate::policy::PolicyEngine,
}
