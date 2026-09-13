//! The coordinator's HTTP accept loop: `broauth-serve`, shared with the
//! signers so both enforce identical connection limits. Re-exported here so
//! `broauth_server::serve::*` keeps its existing paths.
pub use broauth_serve::*;
