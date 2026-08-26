use std::fmt;

use zeroize::ZeroizeOnDrop;

/// The OPAQUE export key - a deterministic function of the password and the
/// registration envelope, *not* randomized per session (unlike `SessionKey`).
/// Wrapped in its own type specifically to get `ZeroizeOnDrop`, since
/// opaque-ke's own `Output<OprfHash<CS>>` return type does not scrub itself on
/// drop (see docs/DESIGN_DELTA.md item 3).
#[derive(ZeroizeOnDrop)]
pub struct ExportKey(Vec<u8>);

impl ExportKey {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Deliberately no `Debug`/`Display` impl that prints the bytes - accidentally
/// logging an export key would be exactly the kind of leak
/// docs/SECURITY_REVIEW_CHECKLIST.md's logging section warns against.
impl fmt::Debug for ExportKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ExportKey(<{} bytes, redacted>)", self.0.len())
    }
}

/// The AKE session key - randomized per login, unlike `ExportKey`. Also
/// zeroized on drop for the same reason.
#[derive(ZeroizeOnDrop)]
pub struct SessionKey(Vec<u8>);

impl SessionKey {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionKey(<{} bytes, redacted>)", self.0.len())
    }
}

impl PartialEq for SessionKey {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.0.ct_eq(&other.0).into()
    }
}

/// The serialized OPAQUE registration record ("password file" in opaque-ke's
/// own terminology) - what `users.opaque_envelope` in DATABASE_SCHEMA.md
/// actually stores. Per THREAT_MODEL.md #1, this is not password-equivalent,
/// but it's still the single most sensitive column in that table, so its
/// `Display` output is redacted rather than hex-dumping the record - a
/// deliberate defense against the record ending up in a log line via a
/// careless `format!("{record}")`, not just a Debug-derive oversight.
pub struct OpaqueRecord(Vec<u8>);

impl OpaqueRecord {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for OpaqueRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpaqueRecord(<{} bytes, redacted>)", self.0.len())
    }
}

impl fmt::Debug for OpaqueRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
