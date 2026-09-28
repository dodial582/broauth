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
            resource_servers: Default::default(),
            http_client,
            at_rest_identity: Arc::new(age::x25519::Identity::generate()),
            dpop_validity_seconds: 60,
            dpop_prune_interval_seconds: 300,
            trusted_proxy_ips: Arc::new(Vec::new()),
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
