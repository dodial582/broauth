//! A wrapper around `frost-ed25519` implementing FROST (RFC 9591) threshold
//! signing for the issuer key, per docs/ARCHITECTURE_DECISION.md Problem 3
//! Option B: no single server process ever holds the reassembled issuer
//! private key. See docs/DESIGN_DELTA.md for where this crate's design had to
//! be corrected against frost-ed25519's real API - most notably, the library
//! does not enforce single-use nonces itself, so this crate does.

mod dkg;
mod error;
mod flow;
mod key;
mod nonces;

pub use dkg::{dkg_part1, dkg_part2, dkg_part3};
pub use error::FrostError;
pub use flow::{KeyGenOutput, aggregate, generate_with_dealer, round1_commit, round2_sign};
pub use key::GroupPublicKey;
pub use nonces::SigningNonces;

// Re-exported so callers can name these types without a direct frost-ed25519
// dependency of their own.
pub use frost_ed25519::keys::dkg::{round1 as dkg_round1, round2 as dkg_round2};
pub use frost_ed25519::keys::{KeyPackage, PublicKeyPackage};
pub use frost_ed25519::round1::SigningCommitments;
pub use frost_ed25519::round2::SignatureShare;
pub use frost_ed25519::{Identifier, Signature, SigningPackage};
