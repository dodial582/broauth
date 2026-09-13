// Generates tests/fixtures/dpop-contract.json - the shared corpus that all
// three DPoP verifiers are tested against.
//
//   node tests/fixtures/generate-dpop-contract.mjs
//
// Every case here exists because a numbered requirement in
// docs/DPOP_VERIFIER_CONTRACT.md says so. The document is the source; this
// file encodes it. Do not add a case without adding the requirement first.
//
// The corpus is COMMITTED, not generated at test time, so all three runners
// read identical bytes and a regeneration that changes behaviour shows up as
// a diff to review rather than as a silently different test run.
import { webcrypto } from "node:crypto";
import { writeFileSync } from "node:fs";

const b64u = (b) => Buffer.from(b).toString("base64url");
const enc = (o) => b64u(Buffer.from(JSON.stringify(o)));

// A fixed seed so the corpus is byte-stable across regenerations.
const SEED = Buffer.from("broauth-dpop-contract-corpus-seed-v1".padEnd(32, "\0").slice(0, 32));

const HTM = "GET";
const HTU = "https://rs.example/resource";
const TOKEN = "11111111-1111-4111-8111-111111111111";
const OTHER_TOKEN = "22222222-2222-4222-8222-222222222222";

// --- keys ------------------------------------------------------------------
// Ed25519 from a fixed seed: pkcs8 wrapper around the raw seed.
const pkcs8 = Buffer.concat([
  Buffer.from("302e020100300506032b657004220420", "hex"),
  SEED,
]);
const edPriv = await webcrypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
const edPubRaw = await webcrypto.subtle.exportKey(
  "jwk",
  await webcrypto.subtle.importKey(
    "raw",
    Buffer.from(
      (await webcrypto.subtle.exportKey("jwk", edPriv)).x
        .replace(/-/g, "+").replace(/_/g, "/"),
      "base64",
    ),
    { name: "Ed25519" },
    true,
    ["verify"],
  ),
);
const EDJWK = { crv: "Ed25519", kty: "OKP", x: edPubRaw.x };

// ES256, generated once and pinned into the corpus so it too is stable.
const ec = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const ecJwkFull = await webcrypto.subtle.exportKey("jwk", ec.publicKey);
const ECJWK = { crv: "P-256", kty: "EC", x: ecJwkFull.x, y: ecJwkFull.y };

async function thumbprint(jwk) {
  const canonical =
    jwk.kty === "EC"
      ? JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })
      : JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  return b64u(new Uint8Array(await webcrypto.subtle.digest("SHA-256", Buffer.from(canonical, "utf8"))));
}
const ED_JKT = await thumbprint(EDJWK);
const EC_JKT = await thumbprint(ECJWK);

const ath = (tok) =>
  webcrypto.subtle.digest("SHA-256", Buffer.from(tok, "utf8")).then((d) => b64u(new Uint8Array(d)));

// --- proof construction ----------------------------------------------------
// A fixed timestamp in the past, so the corpus is byte-stable. Freshness is
// then a nuisance for every case that is not about freshness, so each case
// carries the window the runner should use: Layer A cases effectively disable
// it (they are not testing iat), and B3 uses a real one so its ancient iat is
// rejected for the reason the case exists.
const NOW = 1_700_000_000;
const NO_FRESHNESS = 10_000_000_000;
const REAL_FRESHNESS = 60;

async function sign(headerObj, claimsObj, { key = edPriv, alg = "ed", tamper = false } = {}) {
  const signingInput = `${enc(headerObj)}.${enc(claimsObj)}`;
  const params = alg === "ec" ? { name: "ECDSA", hash: "SHA-256" } : { name: "Ed25519" };
  const sig = new Uint8Array(
    await webcrypto.subtle.sign(params, key, Buffer.from(signingInput, "utf8")),
  );
  if (tamper) sig[0] ^= 0xff;
  return `${signingInput}.${b64u(sig)}`;
}

async function edProof({ header = {}, claims = {}, tamper = false } = {}) {
  return sign(
    { typ: "dpop+jwt", alg: "Ed25519", jwk: EDJWK, ...header },
    { htm: HTM, htu: HTU, iat: NOW, jti: "corpus-jti-1", ath: await ath(TOKEN), ...claims },
    { tamper },
  );
}

const ALL = ["rust", "node", "python"];
const VERIFIERS = ["node", "python"];
const cases = [];
// Default: freshness disabled. A case that is about freshness overrides it.
const add = (c) => cases.push({ max_age_seconds: NO_FRESHNESS, ...c });

// ============================ LAYER A ======================================
add({ id: "A0-valid-ed25519", layer: "A", applies_to: ALL, expect: "accept",
  max_age_seconds: NO_FRESHNESS,
  requirement: "A1,A3,A5,A9 - the baseline every runner must accept",
  proof: await edProof({ header: { alg: "Ed25519" } }), expect_jkt: ED_JKT });

add({ id: "A3-valid-eddsa-spelling", layer: "A", applies_to: ALL, expect: "accept",
  max_age_seconds: NO_FRESHNESS,
  requirement: "A3 - RFC 8037 'EdDSA' must be accepted alongside RFC 9864 'Ed25519'",
  proof: await edProof({ header: { alg: "EdDSA" } }), expect_jkt: ED_JKT });

add({ id: "A1-not-three-segments", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A1 - a compact JWS has exactly three segments",
  proof: (await edProof()).split(".").slice(0, 2).join(".") });

add({ id: "A1-header-not-json", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A1 - the header must be valid JSON",
  proof: `${b64u(Buffer.from("not json"))}.${(await edProof()).split(".").slice(1).join(".")}` });

add({ id: "A2-typ-not-dpop", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A2 - typ must be exactly dpop+jwt",
  proof: await edProof({ header: { typ: "jwt" } }) });

add({ id: "A3-alg-none", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A3 - alg must not be none",
  proof: await edProof({ header: { alg: "none" } }) });

add({ id: "A3-alg-hs256-mac", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A3 - alg must not be a MAC",
  proof: await edProof({ header: { alg: "HS256" } }) });

add({ id: "A4-alg-disagrees-with-key-type", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A4 - alg is checked together with kty/crv, never alone",
  proof: await edProof({ header: { alg: "ES256" } }) });

add({ id: "A5-tampered-signature", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A5 - the signature must verify against the embedded key",
  proof: await edProof({ tamper: true }) });

add({ id: "A6-jwk-contains-private-key", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A6 - RFC 9449 4.3(7), a normative MUST: jwk must not contain a private key",
  proof: await edProof({ header: { jwk: { ...EDJWK, d: b64u(SEED) } } }) });

for (const claim of ["htm", "htu", "iat", "jti"]) {
  add({ id: `A7-missing-${claim}`, layer: "A", applies_to: ALL, expect: "reject",
    requirement: `A7 - required claim ${claim} must be present`,
    proof: await edProof({ claims: { [claim]: undefined } }) });
}

for (const field of ["jku", "x5u", "x5c", "crit"]) {
  add({ id: `A8-header-${field}`, layer: "A", applies_to: ALL, expect: "reject",
    requirement: `A8 - ${field} must be rejected (hardening beyond the RFC)`,
    proof: await edProof({ header: { [field]: field === "crit" ? ["x"] : "x" } }) });
}

// ES256 was a capability difference until the verifiers gained it. It is now
// a case every runner must accept, plus the negatives that guard the new
// surface the same way the Ed25519 surface is guarded.
add({ id: "A3-valid-es256", layer: "A", applies_to: ALL, expect: "accept",
  requirement:
    "A3 - ES256 must be accepted by all three. openid-client's randomDPoPKeyPair() " +
    "defaults to it (generateKeyPair(alg ?? 'ES256')) and does NOT consult the issuer's " +
    "advertised algorithms, so a developer writing the natural one-liner gets an ES256 key. " +
    "A verifier less capable than its issuer refuses a client the issuer just authenticated.",
  expect_jkt: EC_JKT,
  proof: await sign(
    { typ: "dpop+jwt", alg: "ES256", jwk: ECJWK },
    { htm: HTM, htu: HTU, iat: NOW, jti: "corpus-jti-es256", ath: await ath(TOKEN) },
    { key: ec.privateKey, alg: "ec" },
  ) });

add({ id: "A4-es256-alg-with-okp-key", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A4 - ES256 declared over an Ed25519 OKP key is alg confusion",
  proof: await edProof({ header: { alg: "ES256" } }) });

add({ id: "A4-eddsa-alg-with-ec-key", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A4 - EdDSA declared over a P-256 EC key is alg confusion",
  proof: await sign(
    { typ: "dpop+jwt", alg: "EdDSA", jwk: ECJWK },
    { htm: HTM, htu: HTU, iat: NOW, jti: "corpus-jti-ec-eddsa", ath: await ath(TOKEN) },
    { key: ec.privateKey, alg: "ec" },
  ) });

add({ id: "A4-es256-wrong-curve", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A4 - ES256 is P-256 only; another curve must not be accepted under it",
  proof: await sign(
    { typ: "dpop+jwt", alg: "ES256", jwk: { ...ECJWK, crv: "P-384" } },
    { htm: HTM, htu: HTU, iat: NOW, jti: "corpus-jti-p384", ath: await ath(TOKEN) },
    { key: ec.privateKey, alg: "ec" },
  ) });

add({ id: "A5-es256-tampered-signature", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A5 - an ES256 signature must verify, same as Ed25519",
  proof: await sign(
    { typ: "dpop+jwt", alg: "ES256", jwk: ECJWK },
    { htm: HTM, htu: HTU, iat: NOW, jti: "corpus-jti-es256-tamper", ath: await ath(TOKEN) },
    { key: ec.privateKey, alg: "ec", tamper: true },
  ) });

add({ id: "A5-es256-missing-y", layer: "A", applies_to: ALL, expect: "reject",
  requirement: "A5 - an EC jwk without y cannot name a point and must be refused",
  proof: await sign(
    { typ: "dpop+jwt", alg: "ES256", jwk: { crv: "P-256", kty: "EC", x: ECJWK.x } },
    { htm: HTM, htu: HTU, iat: NOW, jti: "corpus-jti-noy", ath: await ath(TOKEN) },
    { key: ec.privateKey, alg: "ec" },
  ) });

// ============================ LAYER B ======================================
// The crate is structurally exempt: it is handed one string and no request,
// no store and no issuer. Each case asserts the verifiers REJECT and the
// crate ACCEPTS - so a future change moving the boundary fails the Rust runner.
const B = (id, requirement, proof, extra = {}) =>
  add({ id, layer: "B", applies_to: VERIFIERS, expect: "reject", rust_expect: "accept",
        requirement, proof, ...extra });

B("B1-htm-mismatch", "B1 - htm must match the request method",
  await edProof({ claims: { htm: "DELETE" } }));
B("B2-htu-mismatch", "B2 - htu must match the URL this server was reached at",
  await edProof({ claims: { htu: "https://evil.example/resource" } }));
B("B3-iat-far-in-the-past", "B3 - iat must be within an acceptable window",
  await edProof({ claims: { iat: NOW - 86_400 } }), { max_age_seconds: REAL_FRESHNESS });
B("B5-ath-for-another-token", "B5 - ath must hash the token actually presented",
  await edProof({ claims: { ath: await ath(OTHER_TOKEN) } }));
B("B6-token-bound-to-another-key",
  "B6 - the token's cnf.jkt must equal the proof's jkt",
  await edProof(), { stub: { active: true, jkt: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } });
B("B6-token-inactive", "B6 - the token must introspect as active",
  await edProof({ claims: { jti: "corpus-jti-inactive" } }), { stub: { active: false } });
B("B7-token-for-another-audience",
  "B7 - the token's aud must equal this resource server's own identifier",
  await edProof({ claims: { jti: "corpus-jti-other-audience" } }),
  { stub: { active: true, aud: "https://another-resource-server.example" } });
B("B4-replayed-jti", "B4 - a jti must not be accepted twice",
  await edProof({ claims: { jti: "corpus-jti-replay" } }), { present_twice: true });

const corpus = {
  version: 1,
  contract: "docs/DPOP_VERIFIER_CONTRACT.md",
  generated_by: "tests/fixtures/generate-dpop-contract.mjs",
  note:
    "Committed, not generated at test time: all three runners must read identical bytes. " +
    "Regenerating is a reviewable diff, never a silently different run.",
  request: { htm: HTM, htu: HTU, access_token: TOKEN, now: NOW },
  key: { jwk: EDJWK, jkt: ED_JKT },
  ec_key: { jwk: ECJWK, jkt: EC_JKT },
  cases,
};
const out = new URL("./dpop-contract.json", import.meta.url).pathname;
writeFileSync(out, JSON.stringify(corpus, null, 2) + "\n");
console.log(`wrote ${cases.length} cases -> ${out}`);
console.log(`  layer A: ${cases.filter((c) => c.layer === "A").length}`);
console.log(`  layer B: ${cases.filter((c) => c.layer === "B").length}`);
