use opaque_ke::{
    ClientRegistration, ClientRegistrationFinishParameters, RegistrationRequest,
    RegistrationResponse, RegistrationUpload, ServerRegistration,
};
use rand_core::{CryptoRng, RngCore};

use crate::cipher_suite::BroAuthCipherSuite;
use crate::config::ServerConfig;
use crate::error::OpaqueError;
use crate::key_material::{ExportKey, OpaqueRecord};

/// Client-side state carried between `client_register_start` and
/// `client_register_finish`. Not `Clone`/`Copy` - it's consumed by `finish`,
/// matching opaque-ke's own one-shot `ClientRegistration::finish(self, ...)`.
pub struct ClientRegistrationState(ClientRegistration<BroAuthCipherSuite>);

/// Step 1 of 4 (client). Returns the bytes to send to the server, and the
/// state to carry to `client_register_finish`.
pub fn client_register_start<R: RngCore + CryptoRng>(
    rng: &mut R,
    password: &[u8],
) -> Result<(Vec<u8>, ClientRegistrationState), OpaqueError> {
    let result = ClientRegistration::<BroAuthCipherSuite>::start(rng, password)?;
    Ok((
        result.message.serialize().to_vec(),
        ClientRegistrationState(result.state),
    ))
}

/// Step 2 of 4 (server). `credential_identifier` ties this record to a
/// specific account (see docs/DESIGN_DELTA.md item 1) - in practice, the same
/// bytes as `users.id` from docs/DATABASE_SCHEMA.md.
pub fn server_register_start(
    config: &ServerConfig,
    request_bytes: &[u8],
    credential_identifier: &[u8],
) -> Result<Vec<u8>, OpaqueError> {
    let request = RegistrationRequest::deserialize(request_bytes)?;
    let result = ServerRegistration::<BroAuthCipherSuite>::start(
        config.inner(),
        request,
        credential_identifier,
    )?;
    Ok(result.message.serialize().to_vec())
}

/// Step 3 of 4 (client). Returns the bytes to send to the server, and the
/// export key - a deterministic function of password + envelope, consistent
/// across logins (see `tests/correctness.rs`), distinct from the per-session
/// login `SessionKey`.
pub fn client_register_finish<R: RngCore + CryptoRng>(
    rng: &mut R,
    state: ClientRegistrationState,
    password: &[u8],
    response_bytes: &[u8],
) -> Result<(Vec<u8>, ExportKey), OpaqueError> {
    let response = RegistrationResponse::deserialize(response_bytes)?;
    let result = state.0.finish(
        rng,
        password,
        response,
        ClientRegistrationFinishParameters::default(),
    )?;
    Ok((
        result.message.serialize().to_vec(),
        ExportKey::new(result.export_key.to_vec()),
    ))
}

/// Step 4 of 4 (server). Produces the record to store as
/// `users.opaque_envelope` (docs/DATABASE_SCHEMA.md).
pub fn server_register_finish(upload_bytes: &[u8]) -> Result<OpaqueRecord, OpaqueError> {
    let upload = RegistrationUpload::<BroAuthCipherSuite>::deserialize(upload_bytes)?;
    let record = ServerRegistration::finish(upload);
    Ok(OpaqueRecord::new(record.serialize().to_vec()))
}
