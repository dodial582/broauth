#![no_main]

use libfuzzer_sys::fuzz_target;

// Every FROST wire type a real, separate `broauth-signer`/`broauth-server`
// process deserializes from bytes it did not produce itself - the
// confidentiality/authenticity of the *content* is handled elsewhere
// (bearer auth, age encryption for round-2 relay), but a malformed or
// adversarial byte sequence reaching any of these `deserialize` calls must
// not crash the process, whether the source is an honest peer sending
// corrupted data, a compromised coordinator relaying garbage to a signer,
// or a Byzantine signer sending garbage back to the coordinator:
//
// - `dkg_round1::Package` / `dkg_round2::Package`: relayed between
//   signers by the coordinator during the DKG bootstrap ceremony
//   (`broauth-signer/src/routes/dkg.rs`, `broauth-server/src/dkg_setup.rs`).
// - `SigningCommitments` / `SignatureShare`: sent by signers to the
//   coordinator during every signing ceremony
//   (`broauth-server/src/credential.rs`).
// - `SigningPackage`: built by the coordinator and sent *to* signers - the
//   most direct malicious-coordinator-to-honest-signer attack surface,
//   parsed in `broauth-signer/src/routes/sign.rs`.
// - `KeyPackage` / `PublicKeyPackage`: `KeyPackage` never leaves its own
//   signer process except as encrypted-at-rest bytes (`storage.rs`);
//   included here anyway since it shares its deserializer with
//   `PublicKeyPackage`, which does cross HTTP in `dkg-setup`'s round-3
//   responses.
//
// One shared byte input is tried against every parser rather than one
// target per type - they're independent parsers with no interaction, so a
// crash in any one surfaces just as clearly, and this keeps one corpus
// stressing all of them together.
fuzz_target!(|data: &[u8]| {
    let _ = broauth_frost::dkg_round1::Package::deserialize(data);
    let _ = broauth_frost::dkg_round2::Package::deserialize(data);
    let _ = broauth_frost::SigningCommitments::deserialize(data);
    let _ = broauth_frost::SignatureShare::deserialize(data);
    let _ = broauth_frost::SigningPackage::deserialize(data);
    let _ = broauth_frost::KeyPackage::deserialize(data);
    let _ = broauth_frost::PublicKeyPackage::deserialize(data);
});
