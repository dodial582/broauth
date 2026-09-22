// The Node runner over the shared DPoP contract corpus.
//
// Same file the Rust runner (crates/broauth-token/tests/dpop_contract_tests.rs)
// and the Python runner (test_contract.py) read. A divergence between the
// three implementations then shows up as a failing test in exactly the one
// that drifted, naming the case and the requirement it violates.
//
// The corpus is derived from docs/DPOP_VERIFIER_CONTRACT.md, which is the
// contract. Read that first.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createVerifier } from "../dpop-verifier.mjs";
import { startStubIssuer, STUB_AUDIENCE, STUB_INTROSPECTION_SECRET } from "./stub-issuer.mjs";

const corpus = JSON.parse(
  readFileSync(new URL("../../../tests/fixtures/dpop-contract.json", import.meta.url), "utf8"),
);

const mine = corpus.cases.filter((c) => c.applies_to.includes("node"));

test("the corpus is present and this runner is in it", () => {
  assert.ok(corpus.cases.length >= 31, `corpus has only ${corpus.cases.length} cases`);
  assert.ok(mine.length >= 31, `only ${mine.length} cases apply to node - has applies_to drifted?`);
});

test("every corpus case matches this implementation", async (t) => {
  const stub = await startStubIssuer();
  t.after(() => stub.close());

  const failures = [];
  let consumed = 0;

  for (const c of mine) {
    consumed++;
    // Each case says what the issuer should report. Default: the token is
    // live and bound to the key the case expects to be verified against - the
    // Ed25519 corpus key, unless the case declares another (ES256 cases are
    // bound to the EC key) - so only the proof itself is on trial.
    const jkt = c.stub?.jkt ?? c.expect_jkt ?? corpus.key.jkt;
    stub.state.tokens.set(corpus.request.access_token, {
      active: c.stub?.active ?? true,
      sub: "corpus-subject",
      jkt,
      // Undefined unless the case says otherwise: the stub then reports the
      // verifier's own audience, so only B7 puts `aud` on trial.
      aud: c.stub?.aud,
      exp: Math.floor(Date.now() / 1000) + 3600,
    });

    // A fresh verifier per case: the replay store must not leak between them,
    // and the B4 case needs a store that has seen exactly its own proof.
    const verify = createVerifier({
      issuer: stub.issuer,
      audience: STUB_AUDIENCE,
    introspectionSecret: STUB_INTROSPECTION_SECRET,
      maxAgeSeconds: c.max_age_seconds,
    });
    const req = {
      method: corpus.request.htm,
      url: corpus.request.htu,
      authorization: `DPoP ${corpus.request.access_token}`,
      dpop: c.proof,
    };

    let outcome;
    try {
      if (c.present_twice) await verify(req); // the first presentation is legitimate
      await verify(req);
      outcome = "accept";
    } catch {
      outcome = "reject";
    }

    if (outcome !== c.expect) {
      failures.push(
        `${c.id}: this implementation ${outcome.toUpperCase()}ED a proof the contract says it ` +
          `must ${c.expect}.\n    requirement: ${c.requirement}`,
      );
    }
  }

  assert.equal(consumed, mine.length, "the runner must consume every applicable case");
  assert.ok(
    failures.length === 0,
    `\n${failures.length} of ${mine.length} corpus cases diverged:\n\n${failures.join("\n\n")}\n`,
  );
});
