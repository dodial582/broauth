//! Failure injection against the real handlers and PostgreSQL. These tests
//! establish transaction boundaries, not browser or protocol conformance.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_server::credential::issue_credential_with_lifetime;
use broauth_server::repository::{
    BrowserSessionRepository, OAuthClientRepository, RefreshTokenRepository, SessionRepository,
    UserRepository,
};
use broauth_server::state::AppState;
use broauth_token::{create_dpop_proof, create_dpop_proof_with_ath, verify_dpop_proof};
use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

mod common;

fn key() -> SigningKey {
    let mut seed = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

async fn state(pool: PgPool) -> (AppState, common::SignerGuard) {
    let (issuer, http_client, guard) = common::spawn_test_issuer().await;
    (
        AppState {
            policy: Default::default(),
            pool,
            issuer: Arc::new(issuer),
            issuer_url: "https://broauth.test".into(),
            revocation_feed_token: Some("isolated-test-feed-token".into()),
            feed_watermark: Default::default(),
            resource_servers: Default::default(),
            http_client,
            at_rest_identity: Arc::new(age::x25519::Identity::generate()),
            dpop_validity_seconds: 60,
            dpop_prune_interval_seconds: 300,
            trusted_proxy_ips: Arc::new(Vec::new()),
            trusted_proxy_hops: 1,
            cors_allowed_origins: Arc::new(Vec::new()),
            rate_limits: Default::default(),
        },
        guard,
    )
}

async fn admin(state: &AppState) -> (Uuid, SigningKey, String) {
    let key = key();
    let id = Uuid::new_v4();
    let jkt = verify_dpop_proof(&create_dpop_proof(&key, "GET", "https://bootstrap.test/"))
        .unwrap()
        .jkt;
    let claims = json!({"role":"admin","admin_id":id.to_string(),"jkt":jkt})
        .as_object()
        .unwrap()
        .clone()
        .into_iter()
        .collect();
    let credential = issue_credential_with_lifetime(
        &state.issuer,
        &state.http_client,
        key.verifying_key().to_bytes(),
        claims,
        3600,
    )
    .await
    .unwrap();
    (
        id,
        key,
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&credential).unwrap()),
    )
}

struct Account {
    id: Uuid,
    session: Uuid,
    session_key: SigningKey,
}

async fn account(pool: &PgPool) -> Account {
    let id = UserRepository::new(pool)
        .create(
            &format!("{}@example.test", Uuid::new_v4()),
            b"transaction-fixture",
        )
        .await
        .unwrap();
    let session_key = key();
    let jkt = verify_dpop_proof(&create_dpop_proof(
        &session_key,
        "GET",
        "https://fixture.test/",
    ))
    .unwrap()
    .jkt;
    let expiry = Utc::now() + Duration::hours(1);
    let session = SessionRepository::new(pool)
        .create(id, &jkt, expiry, None)
        .await
        .unwrap();
    SessionRepository::new(pool)
        .create(
            id,
            &Uuid::new_v4().to_string(),
            expiry,
            Some("https://api.test"),
        )
        .await
        .unwrap();
    BrowserSessionRepository::new(pool)
        .create(id, expiry)
        .await
        .unwrap();
    let client = Uuid::new_v4().to_string();
    OAuthClientRepository::new(pool)
        .create(&client, None, &[format!("https://rp.test/{client}")])
        .await
        .unwrap();
    RefreshTokenRepository::new(pool)
        .create(
            id,
            &client,
            &jkt,
            "openid",
            Some("https://api.test"),
            expiry,
        )
        .await
        .unwrap();
    Account {
        id,
        session,
        session_key,
    }
}

async fn admin_call(state: &AppState, key: &SigningKey, header: &str, path: &str) -> StatusCode {
    let proof = create_dpop_proof(key, "POST", &format!("https://broauth.test{path}"));
    broauth_server::routes::router_without_rate_limits(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("DPoP", proof)
                .header("X-Admin-Credential", header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

async fn self_call(state: &AppState, a: &Account, method: &str, path: &str) -> StatusCode {
    let token = a.session.to_string();
    let proof = create_dpop_proof_with_ath(
        &a.session_key,
        method,
        &format!("https://broauth.test{path}"),
        &token,
    );
    broauth_server::routes::router_without_rate_limits(state.clone())
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("DPoP", proof)
                .header("Authorization", format!("DPoP {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

async fn fail_insert(pool: &PgPool, table: &str) {
    // table is a test-owned literal, never caller input; isolated sqlx DB.
    assert!(matches!(table, "revocation_events" | "audit_log"));
    sqlx::raw_sql(
        "CREATE FUNCTION fixture_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
         RAISE EXCEPTION 'injected persistence failure'; END $$;",
    )
    .execute(pool)
    .await
    .unwrap();
    let trigger_sql = match table {
        "revocation_events" => {
            "CREATE TRIGGER fixture_fail BEFORE INSERT ON revocation_events FOR EACH ROW EXECUTE FUNCTION fixture_fail();"
        }
        "audit_log" => {
            "CREATE TRIGGER fixture_fail BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION fixture_fail();"
        }
        _ => unreachable!("table validated above"),
    };
    sqlx::raw_sql(trigger_sql).execute(pool).await.unwrap();
}

async fn assert_live(pool: &PgPool, a: &Account) {
    let status: String = sqlx::query_scalar("SELECT account_status FROM users WHERE id=$1")
        .bind(a.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(status, "active", "failed operation changed account state");
    let sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NULL")
            .bind(a.id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(sessions, 2, "failed operation revoked a session");
    let browser: i64 = sqlx::query_scalar("SELECT count(*) FROM browser_sessions WHERE user_id=$1")
        .bind(a.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(browser, 1, "failed operation removed browser session");
    let refresh: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM refresh_tokens WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(a.id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(refresh, 1, "failed operation revoked refresh token");
    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM revocation_events WHERE subject_id=$1")
            .bind(a.id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(events, 0, "failed operation published a false event");
}

#[sqlx::test]
async fn admin_disable_emits_account_disabled(pool: PgPool) {
    let (state, _guard) = state(pool.clone()).await;
    let (_, key, header) = admin(&state).await;
    let a = account(&pool).await;
    let path = format!("/v1/admin/users/{}/disable", a.id);
    assert_eq!(
        admin_call(&state, &key, &header, &path).await,
        StatusCode::ACCEPTED
    );
    let types: Vec<String> =
        sqlx::query_scalar("SELECT event_type FROM revocation_events WHERE subject_id=$1")
            .bind(a.id)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        types,
        vec!["account_disabled"],
        "successful disable has no feed invalidation"
    );
    let active: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NULL")
            .bind(a.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(active, 0);
}

#[sqlx::test]
async fn admin_disable_event_failure_rolls_back(pool: PgPool) {
    let (state, _guard) = state(pool.clone()).await;
    let (_, key, header) = admin(&state).await;
    let a = account(&pool).await;
    fail_insert(&pool, "revocation_events").await;
    assert_eq!(
        admin_call(
            &state,
            &key,
            &header,
            &format!("/v1/admin/users/{}/disable", a.id)
        )
        .await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_live(&pool, &a).await;
}

#[sqlx::test]
async fn admin_disable_audit_failure_rolls_back(pool: PgPool) {
    let (state, _guard) = state(pool.clone()).await;
    let (_, key, header) = admin(&state).await;
    let a = account(&pool).await;
    fail_insert(&pool, "audit_log").await;
    assert_eq!(
        admin_call(
            &state,
            &key,
            &header,
            &format!("/v1/admin/users/{}/disable", a.id)
        )
        .await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_live(&pool, &a).await;
}

#[sqlx::test]
async fn self_disable_event_failure_rolls_back(pool: PgPool) {
    let (state, _guard) = state(pool.clone()).await;
    let a = account(&pool).await;
    fail_insert(&pool, "revocation_events").await;
    assert_eq!(
        self_call(&state, &a, "DELETE", "/v1/me").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_live(&pool, &a).await;
}

#[sqlx::test]
async fn logout_event_failure_rolls_back(pool: PgPool) {
    let (state, _guard) = state(pool.clone()).await;
    let a = account(&pool).await;
    fail_insert(&pool, "revocation_events").await;
    assert_eq!(
        self_call(&state, &a, "POST", "/v1/token/revoke").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_live(&pool, &a).await;
}

#[sqlx::test]
async fn admin_credential_event_failure_rolls_back(pool: PgPool) {
    let (state, _guard) = state(pool.clone()).await;
    let (id, key, header) = admin(&state).await;
    fail_insert(&pool, "revocation_events").await;
    assert_eq!(
        admin_call(
            &state,
            &key,
            &header,
            &format!("/v1/admin/credentials/{id}/revoke")
        )
        .await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM admin_credential_revocations WHERE admin_id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        count, 0,
        "failed operation permanently revoked the credential without an event"
    );
}

#[sqlx::test]
async fn feed_sequence_order_cannot_skip_a_late_commit(pool: PgPool) {
    let mut first = pool.begin().await.unwrap();
    let lower: i64 = sqlx::query_scalar(
        "INSERT INTO revocation_events (event_type,subject_id,set_payload) VALUES ('logout',$1,'{}') RETURNING sequence_number"
    ).bind(Uuid::new_v4()).fetch_one(&mut *first).await.unwrap();
    let second_pool = pool.clone();
    let application = format!("revocation-order-{}", Uuid::new_v4());
    let second_application = application.clone();
    let second = tokio::spawn(async move {
        let mut tx = second_pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('application_name',$1,true)")
            .bind(second_application)
            .execute(&mut *tx)
            .await
            .unwrap();
        let higher: i64 = sqlx::query_scalar(
            "INSERT INTO revocation_events (event_type,subject_id,set_payload) VALUES ('logout',$1,'{}') RETURNING sequence_number"
        ).bind(Uuid::new_v4()).fetch_one(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        higher
    });
    // Wait for either the baseline's unsafe early commit, or the repaired
    // publisher waiting on its transaction lock. Do not manufacture a race
    // by assuming a process had time to start.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event='advisory')"
            ).bind(&application).fetch_one(&pool).await.unwrap();
            if second.is_finished() || waiting { break; }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }).await.unwrap();
    let repo = broauth_server::repository::RevocationEventRepository::new(&pool);
    let before = repo.since(0, 100).await.unwrap();
    let cursor = before.last().map_or(0, |e| e.sequence_number);
    first.commit().await.unwrap();
    let higher = second.await.unwrap();
    assert!(higher > lower);
    let after = repo.since(cursor, 100).await.unwrap();
    assert!(
        after.iter().any(|e| e.sequence_number == lower),
        "a committed event was permanently skipped after a higher sequence advanced the feed cursor"
    );
}

#[sqlx::test]
async fn supersession_invalidates_the_owner_of_the_old_session(pool: PgPool) {
    let a = account(&pool).await;
    let b = account(&pool).await;
    let jkt = verify_dpop_proof(&create_dpop_proof(
        &a.session_key,
        "GET",
        "https://fixture.test/",
    ))
    .unwrap()
    .jkt;
    SessionRepository::new(&pool)
        .revoke_and_create(&jkt, b.id, Utc::now() + Duration::hours(1), None)
        .await
        .unwrap();
    let subjects: Vec<Uuid> = sqlx::query_scalar(
        "SELECT subject_id FROM revocation_events WHERE event_type='session_superseded'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        subjects,
        vec![a.id],
        "feed invalidated the new account, leaving the revoked old account cached"
    );
}

#[sqlx::test]
async fn disabled_user_cannot_authenticate_a_late_created_session(pool: PgPool) {
    let a = account(&pool).await;
    UserRepository::new(&pool)
        .set_account_status(a.id, "disabled")
        .await
        .unwrap();
    // Models a producer that read active before the disable committed and
    // inserted afterward. Query-time defense must refuse this real DB row.
    let token = SessionRepository::new(&pool)
        .create(
            a.id,
            &Uuid::new_v4().to_string(),
            Utc::now() + Duration::hours(1),
            Some("https://api.test"),
        )
        .await
        .unwrap();
    assert!(
        SessionRepository::new(&pool)
            .find_active_by_id(token)
            .await
            .unwrap()
            .is_none(),
        "introspection would accept a token created after the disabled account's feed event"
    );
}

#[sqlx::test]
async fn revocation_closure_logout_all_one_event(pool: PgPool) {
    let (s, _guard) = state(pool.clone()).await;
    let a = account(&pool).await;
    assert_eq!(
        self_call(&s, &a, "POST", "/v1/logout-all").await,
        StatusCode::NO_CONTENT
    );
    for query in [
        "SELECT count(*) FROM sessions WHERE revoked_at IS NULL",
        "SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL",
        "SELECT count(*) FROM browser_sessions",
    ] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(query)
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM revocation_events WHERE event_type='logout'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
}

#[sqlx::test]
async fn revocation_closure_logout_all_event_failure_rolls_back(pool: PgPool) {
    let (s, _guard) = state(pool.clone()).await;
    let a = account(&pool).await;
    fail_insert(&pool, "revocation_events").await;
    assert_eq!(
        self_call(&s, &a, "POST", "/v1/logout-all").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_live(&pool, &a).await;
}

#[sqlx::test]
async fn revocation_closure_empty_feed_rejects_positive_cursor(pool: PgPool) {
    let (s, _guard) = state(pool).await;
    let r = broauth_server::routes::router_without_rate_limits(s)
        .oneshot(
            Request::builder()
                .uri("/v1/oidc/revocations?since=1")
                .header("Authorization", "Bearer isolated-test-feed-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
}

/// Real HTTP requests run in parallel. The INSERT barrier forces an issuance
/// to overlap disable/re-enable instead of relying on sleeps to manufacture it.
#[sqlx::test]
async fn revocation_closure_parallel_issuance_cannot_survive_disable_enable(pool: PgPool) {
    use sha2::{Digest, Sha256};
    let (s, _guard) = state(pool.clone()).await;
    let a = account(&pool).await;
    let (_admin_id, admin_key, admin_header) = admin(&s).await;
    let client_id: String = sqlx::query_scalar("SELECT client_id FROM oauth_clients LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let redirect = format!("https://rp.test/{client_id}");
    let verifier = "test-only-pkce-verifier-for-forced-parallel-issuance";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    broauth_server::repository::AuthorizationCodeRepository::new(&pool)
        .create(
            "parallel-code",
            &client_id,
            a.id,
            &redirect,
            &challenge,
            "S256",
            "openid",
            None,
            None,
            Utc::now() + Duration::minutes(1),
        )
        .await
        .unwrap();
    let mut blocker = pool.begin().await.unwrap();
    // Test-owned advisory namespace, independent of the publisher lock.
    sqlx::query("SELECT pg_advisory_xact_lock(196811, 817)")
        .execute(&mut *blocker)
        .await
        .unwrap();
    sqlx::raw_sql("CREATE FUNCTION fixture_pause_issuance() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(196811,817); RETURN NEW; END $$; CREATE TRIGGER fixture_pause_issuance BEFORE INSERT ON sessions FOR EACH ROW EXECUTE FUNCTION fixture_pause_issuance();")
        .execute(&pool).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let app = broauth_server::routes::router_without_rate_limits(s.clone());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    struct StopServer(tokio::task::JoinHandle<()>);
    impl Drop for StopServer {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _server = StopServer(server);
    let token_endpoint = format!("{endpoint}/v1/oidc/token");
    let proof = create_dpop_proof(&key(), "POST", "https://broauth.test/v1/oidc/token");
    let issuance = tokio::spawn(async move {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "authorization_code"),
                ("client_id", client_id.as_str()),
                ("code", "parallel-code"),
                ("code_verifier", verifier),
                ("redirect_uri", redirect.as_str()),
            ])
            .finish();
        reqwest::Client::new()
            .post(token_endpoint)
            .header("DPoP", proof)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form)
            .send()
            .await
            .unwrap()
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory' AND query LIKE 'INSERT INTO sessions%')")
                .fetch_one(&pool).await.unwrap();
            if waiting { break; }
            assert!(!issuance.is_finished(),"issuance ended before the forced INSERT barrier");
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }).await.unwrap();
    let disabled_path = format!("/v1/admin/users/{}/disable", a.id);
    let enabled_path = format!("/v1/admin/users/{}/enable", a.id);
    let mutation = tokio::spawn(async move {
        let http = reqwest::Client::new();
        let mut statuses = Vec::new();
        for path in [&disabled_path, &enabled_path] {
            let proof =
                create_dpop_proof(&admin_key, "POST", &format!("https://broauth.test{path}"));
            statuses.push(
                http.post(format!("{endpoint}{path}"))
                    .header("DPoP", proof)
                    .header("X-Admin-Credential", &admin_header)
                    .send()
                    .await
                    .unwrap()
                    .status(),
            );
        }
        statuses
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            // On fixed code the user-row lock serializes the mutation; on
            // baseline it commits early while the late INSERT is parked.
            let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'SELECT auth_epoch,account_status FROM users%')")
                .fetch_one(&pool).await.unwrap();
            if mutation.is_finished() || waiting { break; }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }).await.unwrap();
    blocker.commit().await.unwrap();
    let response = issuance.await.unwrap();
    let token_status = response.status();
    let body: serde_json::Value = response.json().await.unwrap();
    let mutations = mutation.await.unwrap();
    println!("parallel HTTP issuance={token_status}; disable/re-enable={mutations:?}");
    assert_eq!(mutations, vec![StatusCode::ACCEPTED, StatusCode::ACCEPTED]);
    assert!(matches!(
        token_status,
        StatusCode::OK | StatusCode::BAD_REQUEST
    ));
    if token_status == StatusCode::OK {
        let token: Uuid = body["access_token"].as_str().unwrap().parse().unwrap();
        assert!(
            SessionRepository::new(&pool)
                .find_active_by_id(token)
                .await
                .unwrap()
                .is_none(),
            "an old authorization crossed disable/re-enable and remained active"
        );
    }
}
