use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, ServerLogin, ServerLoginParameters, ServerRegistration,
};
use rand_core::{CryptoRng, RngCore};

use crate::cipher_suite::BroAuthCipherSuite;
use crate::config::ServerConfig;
use crate::error::OpaqueError;
use crate::key_material::{ExportKey, OpaqueRecord, SessionKey};

pub struct ClientLoginState(ClientLogin<BroAuthCipherSuite>);
pub struct ServerLoginState(ServerLogin<BroAuthCipherSuite>);

impl ServerLoginState {
    /// Real, necessary addition for multi-instance deployments
    /// (docs/DESIGN_DELTA.md): `broauth-server`'s `FlowCorrelation` used to
    /// hold this in an in-process `HashMap`, which cannot survive a
    /// request landing on a different instance than the one that called
    /// `server_login_start`. `ServerLogin::serialize`/`::deserialize` are
    /// real, already-shipped `opaque-ke` API (used elsewhere in this crate
    /// for the OPAQUE messages themselves) - not new cryptography, just
    /// newly exposed through this wrapper so the *state itself*, not just
    /// the wire messages, can be persisted between the two request/response
    /// round trips a real login always needs.
    pub fn serialize(&self) -> Vec<u8> {
        self.0.serialize().to_vec()
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, OpaqueError> {
        Ok(ServerLoginState(
            ServerLogin::<BroAuthCipherSuite>::deserialize(bytes)?,
        ))
    }
}

/// Step 1 of 4 (client).
pub fn client_login_start<R: RngCore + CryptoRng>(
    rng: &mut R,
    password: &[u8],
) -> Result<(Vec<u8>, ClientLoginState), OpaqueError> {
    let result = ClientLogin::<BroAuthCipherSuite>::start(rng, password)?;
    Ok((
        result.message.serialize().to_vec(),
        ClientLoginState(result.state),
    ))
}

/// Step 2 of 4 (server). `record` is `None` when no account exists for
/// `credential_identifier` - opaque-ke still produces a plausible-looking
/// challenge in that case rather than an immediate distinguishable error,
/// which is how OPAQUE avoids leaking "this account doesn't exist" through
/// response shape/timing (see docs/DESIGN_DELTA.md item 7). Callers in
/// `broauth-server` should route both the "no account" and "account
/// exists" cases through this same call, not short-circuit before it.
pub fn server_login_start<R: RngCore + CryptoRng>(
    rng: &mut R,
    config: &ServerConfig,
    record: Option<&OpaqueRecord>,
    request_bytes: &[u8],
    credential_identifier: &[u8],
) -> Result<(Vec<u8>, ServerLoginState), OpaqueError> {
    let password_file = record
        .map(|r| ServerRegistration::<BroAuthCipherSuite>::deserialize(r.as_bytes()))
        .transpose()?;
    let request = CredentialRequest::deserialize(request_bytes)?;
    let result = ServerLogin::start(
        rng,
        config.inner(),
        password_file,
        request,
        credential_identifier,
        ServerLoginParameters::default(),
    )?;
    Ok((
        result.message.serialize().to_vec(),
        ServerLoginState(result.state),
    ))
}

/// Step 3 of 4 (client). Returns `Err` for a wrong password (client-side
/// envelope-open failure, see docs/DESIGN_DELTA.md item 4) *before* any
/// message would be sent back to the server.
pub fn client_login_finish<R: RngCore + CryptoRng>(
    rng: &mut R,
    state: ClientLoginState,
    password: &[u8],
    response_bytes: &[u8],
) -> Result<(Vec<u8>, SessionKey, ExportKey), OpaqueError> {
    let response = CredentialResponse::deserialize(response_bytes)?;
    let result = state.0.finish(
        rng,
        password,
        response,
        ClientLoginFinishParameters::default(),
    )?;
    Ok((
        result.message.serialize().to_vec(),
        SessionKey::new(result.session_key.to_vec()),
        ExportKey::new(result.export_key.to_vec()),
    ))
}

/// Step 4 of 4 (server). This, not the client's self-reported success from
/// `client_login_finish`, is the authoritative decision for whether the
/// server actually issues a session (docs/DESIGN_DELTA.md item 4).
pub fn server_login_finish(
    state: ServerLoginState,
    finalization_bytes: &[u8],
) -> Result<SessionKey, OpaqueError> {
    let finalization = CredentialFinalization::deserialize(finalization_bytes)?;
    let result = state
        .0
        .finish(finalization, ServerLoginParameters::default())?;
    Ok(SessionKey::new(result.session_key.to_vec()))
}
