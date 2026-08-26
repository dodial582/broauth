use std::cell::Cell;

use crate::error::FrostError;

/// Wraps `frost_ed25519::round1::SigningNonces` with mandatory single-use
/// enforcement. The underlying library type derives `Clone` and its own
/// `round2::sign` takes nonces by shared reference, so nothing in the library
/// itself stops a caller from signing twice with the same nonces - despite the
/// library's own doc comment stating that reuse leaks the signing key (see
/// docs/DESIGN_DELTA.md item 8). This wrapper makes that mandatory, the same
/// way the original TOTP design made replay-cache checking mandatory rather
/// than optional integrator responsibility.
pub struct SigningNonces {
    inner: frost_ed25519::round1::SigningNonces,
    used: Cell<bool>,
}

impl SigningNonces {
    pub(crate) fn new(inner: frost_ed25519::round1::SigningNonces) -> Self {
        Self {
            inner,
            used: Cell::new(false),
        }
    }

    /// Marks these nonces as used, returning an error instead of allowing a
    /// second use. Called internally by `round2_sign` before it ever touches
    /// the underlying nonces.
    pub(crate) fn mark_used(&self) -> Result<(), FrostError> {
        if self.used.replace(true) {
            Err(FrostError::NonceAlreadyUsed)
        } else {
            Ok(())
        }
    }

    pub(crate) fn inner(&self) -> &frost_ed25519::round1::SigningNonces {
        &self.inner
    }
}
