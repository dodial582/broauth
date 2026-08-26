use broauth_frost::Identifier;
use serde::{Deserialize, Serialize};

/// One `broauth-signer` process the coordinator talks to - never a key
/// share, only where to reach it and how to authenticate.
#[derive(Serialize, Deserialize, Clone)]
pub struct SignerPeer {
    pub identifier: Identifier,
    pub base_url: String,
    pub bearer_token: String,
}

/// Operator-provisioned input, written once before the DKG setup tool
/// ever runs - who the signers are and the real signing threshold. Not
/// secret in the OPAQUE-server-config sense, but the bearer tokens in it
/// are real credentials, so this file is treated the same as any other
/// `secrets/` content: gitignored, not committed.
#[derive(Serialize, Deserialize)]
pub struct SignersFile {
    pub min_signers: u16,
    pub signers: Vec<SignerPeer>,
}

/// The *output* of a completed DKG ceremony (see `dkg_setup::run_ceremony`),
/// purely public data (a `PublicKeyPackage` and a version tag). Unlike
/// every other file under `secrets/`, this one carries no confidentiality
/// requirement at all, only integrity (it must be exactly what every
/// signer's own DKG round 3 agreed on).
#[derive(Serialize, Deserialize)]
pub struct IssuerFrostFile {
    pub public_key_package: String,
    pub issuer_key_version: i32,
}
