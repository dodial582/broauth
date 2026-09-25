//! A signer's round-1 nonces wait in memory for a round 2 that may never come:
//! the coordinator abandons a ceremony whenever a participant fails round 2
//! (it restarts without that signer), a coordinator can crash between rounds,
//! and anything holding the bearer token can call round 1 in a loop. The store
//! used to be an unbounded `HashMap` with no expiry, so every abandoned
//! ceremony leaked one entry for the life of the process.
//!
//! `PendingNonces` bounds it in time (an entry older than its TTL is gone) and
//! in space (a full store refuses new ceremonies rather than growing).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use broauth_signer::state::{PendingNonces, PendingNoncesInsertError};
use uuid::Uuid;

const TTL: Duration = Duration::from_secs(60);

#[test]
fn nonces_are_taken_exactly_once_within_their_ttl() {
    let mut store = PendingNonces::new(TTL, 8);
    let id = Uuid::new_v4();
    let now = Instant::now();
    store.insert(id, 7u32, now).unwrap();
    assert_eq!(store.take(id, now + Duration::from_secs(1)), Some(7));
    assert_eq!(
        store.take(id, now + Duration::from_secs(1)),
        None,
        "single use"
    );
}

#[test]
fn a_duplicate_pending_ceremony_keeps_the_original_nonces() {
    let mut store = PendingNonces::new(TTL, 8);
    let id = Uuid::new_v4();
    let now = Instant::now();
    store.insert(id, 7u32, now).unwrap();
    assert_eq!(
        store.insert(id, 99u32, now + Duration::from_secs(1)),
        Err(PendingNoncesInsertError::Duplicate),
        "a duplicate round 1 must be rejected without replacing the original"
    );
    assert_eq!(store.len(), 1);
    assert_eq!(store.take(id, now + Duration::from_secs(2)), Some(7));
}

#[test]
fn nonces_older_than_the_ttl_are_never_returned() {
    let mut store = PendingNonces::new(TTL, 8);
    let id = Uuid::new_v4();
    let now = Instant::now();
    store.insert(id, 7u32, now).unwrap();
    assert_eq!(store.take(id, now + TTL + Duration::from_millis(1)), None);
}

#[test]
fn a_full_store_refuses_new_ceremonies_instead_of_growing() {
    let mut store = PendingNonces::new(TTL, 2);
    let now = Instant::now();
    store.insert(Uuid::new_v4(), 1u32, now).unwrap();
    store.insert(Uuid::new_v4(), 2u32, now).unwrap();
    assert_eq!(
        store.insert(Uuid::new_v4(), 3u32, now),
        Err(PendingNoncesInsertError::Full),
        "a third live ceremony must be refused"
    );
    assert_eq!(store.len(), 2);
}

#[test]
fn expired_entries_are_reclaimed_to_make_room() {
    let mut store = PendingNonces::new(TTL, 2);
    let now = Instant::now();
    store.insert(Uuid::new_v4(), 1u32, now).unwrap();
    store.insert(Uuid::new_v4(), 2u32, now).unwrap();
    let later = now + TTL + Duration::from_millis(1);
    store
        .insert(Uuid::new_v4(), 3u32, later)
        .expect("abandoned ceremonies past their TTL must not hold capacity");
    assert_eq!(store.len(), 1);
}
