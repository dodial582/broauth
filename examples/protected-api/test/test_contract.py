"""The Python runner over the shared DPoP contract corpus.

Same file the Rust runner (crates/broauth-token/tests/dpop_contract_tests.rs)
and the Node runner (contract.test.mjs) read. A divergence between the three
implementations shows up as a failing test in exactly the one that drifted,
naming the case and the requirement it violates.

The corpus is derived from docs/DPOP_VERIFIER_CONTRACT.md, which is the
contract. Read that first.
"""

import json
import pathlib
import sys
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import verify_dpop as V  # noqa: E402

from test_verify_dpop import STUB_AUDIENCE, STUB_INTROSPECTION_SECRET, StubIssuer  # noqa: E402

CORPUS_PATH = (
    pathlib.Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "dpop-contract.json"
)
CORPUS = json.loads(CORPUS_PATH.read_text())
MINE = [c for c in CORPUS["cases"] if "python" in c["applies_to"]]


class ContractTest(unittest.TestCase):
    def test_the_corpus_is_present_and_this_runner_is_in_it(self):
        self.assertGreaterEqual(
            len(CORPUS["cases"]), 31, f"corpus has only {len(CORPUS['cases'])} cases"
        )
        self.assertGreaterEqual(
            len(MINE), 31, f"only {len(MINE)} cases apply to python - has applies_to drifted?"
        )

    def test_every_corpus_case_matches_this_implementation(self):
        stub = StubIssuer()
        self.addCleanup(stub.close)
        token = CORPUS["request"]["access_token"]
        failures = []
        consumed = 0

        for c in MINE:
            consumed += 1
            # Each case says what the issuer should report. Default: live and
            # bound to the corpus key, so only the proof itself is on trial.
            s = c.get("stub") or {}
            stub.tokens[token] = {
                "active": s.get("active", True),
                "sub": "corpus-subject",
                "jkt": s.get("jkt", c.get("expect_jkt", CORPUS["key"]["jkt"])),
                # The verifier's own audience unless the case says otherwise.
                "aud": s.get("aud", STUB_AUDIENCE),
                "exp": int(time.time()) + 3600,
            }
            # The replay store must not leak between cases; B4 needs one that
            # has seen exactly its own proof.
            V._SEEN.clear()
            V._CACHE.clear()
            V._CACHE_CFG = None

            kw = dict(
                method=CORPUS["request"]["htm"],
                url=CORPUS["request"]["htu"],
                authorization=f"DPoP {token}",
                dpop=c["proof"],
                issuer=stub.issuer,
                audience=STUB_AUDIENCE,
                introspection_secret=STUB_INTROSPECTION_SECRET,
                max_age_seconds=c["max_age_seconds"],
            )
            try:
                if c.get("present_twice"):
                    V.verify(**kw)  # the first presentation is legitimate
                V.verify(**kw)
                outcome = "accept"
            except V.DpopError:
                outcome = "reject"
            except Exception as e:  # noqa: BLE001 - anything else is also a divergence
                outcome = f"raised {type(e).__name__}"

            if outcome != c["expect"]:
                failures.append(
                    f"{c['id']}: this implementation {outcome.upper()}ED a proof the contract "
                    f"says it must {c['expect']}.\n    requirement: {c['requirement']}"
                )

        self.assertEqual(consumed, len(MINE), "the runner must consume every applicable case")
        self.assertFalse(
            failures,
            f"\n{len(failures)} of {len(MINE)} corpus cases diverged:\n\n"
            + "\n\n".join(failures)
            + "\n",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
