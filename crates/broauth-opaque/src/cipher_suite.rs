use opaque_ke::argon2::Argon2;
use opaque_ke::{Ristretto255, TripleDh};

/// The concrete OPAQUE ciphersuite this crate uses, taken directly from
/// opaque-ke 4.0.1's own shipped `examples/simple_login.rs` reference, not
/// invented (see docs/DESIGN_DELTA.md item 2). Ristretto255 for the
/// OPRF/key-exchange group, Sha512 as the transcript hash, Argon2 as the key
/// stretching function applied to the password-derived key before it's used.
pub struct BroAuthCipherSuite;

impl opaque_ke::CipherSuite for BroAuthCipherSuite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2::Sha512>;
    type Ksf = Argon2<'static>;
}
