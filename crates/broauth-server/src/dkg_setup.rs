//! One-time DKG ceremony orchestration, run by the `dkg-setup` binary, not
//! by the main HTTP-serving coordinator - this only ever runs once (or
//! again, deliberately, for a real key rotation), not on every startup.
//! Talks to real, already-running `broauth-signer` processes over HTTP;
//! never touches any process's private key material directly. Round-1
//! packages and each signer's transport public key cross this wire in the
//! clear (both are public data); round-2 packages - real secret shares,
//! one per recipient - cross it only as age ciphertext this coordinator
//! has no identity to decrypt, so it relays what it structurally cannot
//! read. This mirrors what `broauth-signer`'s own `tests/protocol_tests.rs`
//! already proved works over a real HTTP transport, now against real
//! separate processes instead of in-process routers.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use broauth_frost::{Identifier, PublicKeyPackage};
use serde::{Deserialize, Serialize};

use crate::frost_config::SignerPeer;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
fn unb64(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD.decode(s).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
struct TransportKeyResponse {
    age_public_key: String,
}

#[derive(Deserialize)]
struct Round1Response {
    package: String,
}

#[derive(Serialize)]
struct Round2RequestBody<'a> {
    round1_packages: &'a BTreeMap<Identifier, String>,
    recipient_transport_keys: &'a BTreeMap<Identifier, String>,
}

#[derive(Deserialize)]
struct Round2Response {
    round2_packages: BTreeMap<Identifier, String>,
}

#[derive(Serialize)]
struct Round3RequestBody<'a> {
    round1_packages: &'a BTreeMap<Identifier, String>,
    round2_packages: &'a BTreeMap<Identifier, String>,
}

#[derive(Deserialize)]
struct Round3Response {
    public_key_package: String,
}

/// Runs the full 3-round DKG ceremony against every peer in `peers`,
/// driving each real HTTP call in sequence per round (round *N+1* cannot
/// start until every peer has finished round *N* - a real protocol
/// dependency, not a missed optimization opportunity). Returns the
/// resulting `PublicKeyPackage`, verified identical across every peer's
/// own round-3 response before being trusted - if any peer disagrees,
/// this is a hard error, not a best-effort majority pick.
pub async fn run_ceremony(
    client: &reqwest::Client,
    peers: &[SignerPeer],
) -> Result<PublicKeyPackage, Box<dyn std::error::Error>> {
    // Real round-2 confidentiality: each signer's outgoing round-2
    // packages are real secret shares meant for exactly one recipient, so
    // this coordinator - which relays them - must never be able to read
    // them. Collect every peer's own age transport public key first (public
    // data, safe to fetch and relay in the clear, the same as a round-1
    // package) so each signer can encrypt its round-2 output to the right
    // recipient before handing it back.
    let mut transport_keys: BTreeMap<Identifier, String> = BTreeMap::new();
    for peer in peers {
        let resp: TransportKeyResponse = client
            .get(format!("{}/dkg/transport-key", peer.base_url))
            .bearer_auth(&peer.bearer_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        transport_keys.insert(peer.identifier, resp.age_public_key);
    }

    let mut round1_packages: BTreeMap<Identifier, String> = BTreeMap::new();
    for peer in peers {
        let resp: Round1Response = client
            .post(format!("{}/dkg/round1", peer.base_url))
            .bearer_auth(&peer.bearer_token)
            .json(&serde_json::json!({}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        round1_packages.insert(peer.identifier, resp.package);
        println!("  round1 complete: {:?}", peer.identifier);
    }

    let mut round2_outgoing: BTreeMap<Identifier, BTreeMap<Identifier, String>> = BTreeMap::new();
    for peer in peers {
        let others: BTreeMap<Identifier, String> = round1_packages
            .iter()
            .filter(|(id, _)| **id != peer.identifier)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let other_transport_keys: BTreeMap<Identifier, String> = transport_keys
            .iter()
            .filter(|(id, _)| **id != peer.identifier)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let resp: Round2Response = client
            .post(format!("{}/dkg/round2", peer.base_url))
            .bearer_auth(&peer.bearer_token)
            .json(&Round2RequestBody {
                round1_packages: &others,
                recipient_transport_keys: &other_transport_keys,
            })
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        round2_outgoing.insert(peer.identifier, resp.round2_packages);
        println!("  round2 complete: {:?}", peer.identifier);
    }

    let mut public_key_package: Option<PublicKeyPackage> = None;
    for peer in peers {
        let mut received: BTreeMap<Identifier, String> = BTreeMap::new();
        for (sender, outgoing) in round2_outgoing
            .iter()
            .filter(|(sender, _)| **sender != peer.identifier)
        {
            let package = outgoing.get(&peer.identifier).ok_or_else(|| {
                format!(
                    "signer {sender:?} did not address a round2 package to {:?} - the ceremony \
                     cannot complete",
                    peer.identifier
                )
            })?;
            received.insert(*sender, package.clone());
        }
        let others: BTreeMap<Identifier, String> = round1_packages
            .iter()
            .filter(|(id, _)| **id != peer.identifier)
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let resp: Round3Response = client
            .post(format!("{}/dkg/round3", peer.base_url))
            .bearer_auth(&peer.bearer_token)
            .json(&Round3RequestBody {
                round1_packages: &others,
                round2_packages: &received,
            })
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let pkp_bytes = unb64(&resp.public_key_package)?;
        let pkp = PublicKeyPackage::deserialize(&pkp_bytes)?;
        if let Some(existing) = &public_key_package {
            if pkp.verifying_key().serialize()? != existing.verifying_key().serialize()? {
                return Err(format!(
                    "signer {:?} produced a different group public key than an earlier signer - \
                     the ceremony did not complete consistently, refusing to trust any result",
                    peer.identifier
                )
                .into());
            }
        } else {
            public_key_package = Some(pkp);
        }
        println!("  round3 complete: {:?}", peer.identifier);
    }

    public_key_package.ok_or_else(|| "no peers provided".into())
}

pub fn encode_public_key_package(
    pkp: &PublicKeyPackage,
) -> Result<String, Box<dyn std::error::Error>> {
    Ok(b64(&pkp.serialize()?))
}
