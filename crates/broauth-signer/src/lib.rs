//! A genuinely separate FROST signer process - one of `max_signers`
//! instances of this same binary, each running as its own OS process with
//! its own memory and its own local key storage, holding exactly one FROST
//! key share. Never the reassembled issuer private key - closes the gap
//! recorded in docs/AUDIT_NOTES.md: `broauth-server` used to run every
//! signer role in one process, which meant a compromise of that one
//! process could forge credentials regardless of FROST's presence in the
//! code. It cannot do that against this deployment shape, because it
//! never holds more than one share.

pub mod age_identity;
pub mod auth;
pub mod error;
pub mod routes;
pub mod serve;
pub mod state;
pub mod storage;
mod util;

pub use error::SignerError;
pub use state::SignerState;
