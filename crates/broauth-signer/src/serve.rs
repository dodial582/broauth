//! How a signer serves HTTP: `broauth-serve`, the same hardened accept loop
//! as the coordinator - header, body and idle timeouts, and a connection
//! ceiling that sheds excess load with `503` and `Retry-After`. The
//! coordinator already treats a signer's 503 as "unavailable, use a spare",
//! so shedding degrades a flooded signer to a skipped one rather than a
//! stalled ceremony. Pinned by `tests/connection_limits_tests.rs`.
pub use broauth_serve::*;

/// Default ceiling on a signer's simultaneous connections; override with
/// `SIGNER_MAX_CONNECTIONS`. A signer's only legitimate client is the
/// coordinator, which opens a handful per ceremony, so this is far above real
/// use and far below the process's file-descriptor limit.
pub const SIGNER_DEFAULT_MAX_CONNECTIONS: usize = 1024;
