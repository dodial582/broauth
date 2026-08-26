//! broauth-cli: integration layer tying broauth-token, broauth-opaque,
//! and broauth-frost into one end-to-end register/login/verify flow.

mod bridge;
mod error;
mod login;
mod registration;
pub mod state;

pub use bridge::{BridgeError, DeviceKeypair, derive_device_keypair};
pub use error::BroAuthError;
pub use login::{authenticate, generate_dpop_proof};
pub use registration::{Credential, RegistrationError, StoredState, complete_registration};
