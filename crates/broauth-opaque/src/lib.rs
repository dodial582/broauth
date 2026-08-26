//! A wrapper around `opaque-ke` implementing OPAQUE (RFC 9807) registration and
//! login, per docs/ARCHITECTURE_DECISION.md's Problem 4 v0.1 scope: password
//! authentication where the server never sees the password. See
//! docs/DESIGN_DELTA.md for where this crate's design had to be corrected
//! against opaque-ke's real API.

mod cipher_suite;
mod config;
mod error;
mod key_material;
mod login;
mod registration;

pub use config::ServerConfig;
pub use error::OpaqueError;
pub use key_material::{ExportKey, OpaqueRecord, SessionKey};
pub use login::{
    ClientLoginState, ServerLoginState, client_login_finish, client_login_start,
    server_login_finish, server_login_start,
};
pub use registration::{
    ClientRegistrationState, client_register_finish, client_register_start, server_register_finish,
    server_register_start,
};
