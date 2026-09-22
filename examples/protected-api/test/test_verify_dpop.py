"""Regression tests for the Python DPoP verifier.

Mirrors the Node suite for every defect that exists in both files. Stub issuer
only - no Docker, no database, no live stack.

    python3 -m unittest discover -s examples/protected-api/test -v

`verify_dpop` keeps its cache, feed cursor and token bucket in module globals,
so every test resets them explicitly in setUp. That is a property of the file
being tested, not of the tests.
"""

import base64
import hashlib
import json
import pathlib
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import verify_dpop as V  # noqa: E402

URL = "http://rs.example/notes"
TOKEN = "11111111-1111-4111-8111-111111111111"


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


class Key:
    def __init__(self):
        self.sk = Ed25519PrivateKey.generate()
        raw = self.sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.jwk = {"crv": "Ed25519", "kty": "OKP", "x": b64u(raw)}
        canonical = json.dumps(
            {"crv": "Ed25519", "kty": "OKP", "x": self.jwk["x"]},
            separators=(",", ":"), sort_keys=True,
        )
        self.jkt = b64u(hashlib.sha256(canonical.encode()).digest())

    def proof(self, token=TOKEN, htm="GET", htu=URL, header=None, over=None):
        h = {"typ": "dpop+jwt", "alg": "Ed25519", "jwk": self.jwk, **(header or {})}
        claims = {
            "htm": htm,
            "htu": htu,
            "iat": int(time.time()),
            "jti": f"jti-{time.time_ns()}",
            "ath": b64u(hashlib.sha256(token.encode()).digest()),
            **(over or {}),
        }
        si = f"{b64u(json.dumps(h).encode())}.{b64u(json.dumps(claims).encode())}"
        return f"{si}.{b64u(self.sk.sign(si.encode()))}"


# The audience every stub token carries unless a test says otherwise.
STUB_AUDIENCE = "https://rs.example"

# Registered for STUB_AUDIENCE. Like the real issuer (RFC 7662 §4) the stub
# refuses introspection without it, so a verifier that stops sending
# credentials fails these tests instead of passing them.
STUB_INTROSPECTION_SECRET = "stub-resource-server-secret"
STUB_INTROSPECTION_AUTH = V._basic_auth(STUB_AUDIENCE, STUB_INTROSPECTION_SECRET)


class StubIssuer:
    """Counts every call and can make either endpoint fail on demand."""

    def __init__(self):
        self.tokens = {}
        self.introspect_count = 0
        self.introspect_unauthorized = 0
        self.feed_count = 0
        self.feed_fails = False
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, body):
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                outer.introspect_count += 1
                if self.headers.get("authorization") != STUB_INTROSPECTION_AUTH:
                    outer.introspect_unauthorized += 1
                    return self._json(401, {"error": "invalid_client"})
                n = int(self.headers.get("content-length", 0))
                body = self.rfile.read(n).decode()
                token = dict(
                    p.split("=", 1) for p in body.split("&") if "=" in p
                ).get("token", "")
                t = outer.tokens.get(token)
                if not t or not t["active"]:
                    return self._json(200, {"active": False})
                self._json(200, {
                    "active": True, "sub": t["sub"], "exp": t["exp"],
                    "token_type": "DPoP", "cnf": {"jkt": t["jkt"]},
                    "aud": t.get("aud", STUB_AUDIENCE),
                })

            def do_GET(self):
                outer.feed_count += 1
                if outer.feed_fails:
                    return self._json(503, {"error": "feed_unavailable"})
                self._json(200, {
                    "events": [], "next_since": 0, "has_more": False,
                    "oldest_available": None, "newest_available": 0,
                })

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.issuer = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def add(self, token, key, sub="subject-1"):
        self.tokens[token] = {
            "active": True, "sub": sub, "jkt": key.jkt, "exp": int(time.time()) + 3600,
        }

    def close(self):
        self.server.shutdown()


class VerifierTest(unittest.TestCase):
    def setUp(self):
        self.stub = StubIssuer()
        self.addCleanup(self.stub.close)
        self.key = Key()
        self.stub.add(TOKEN, self.key)
        # Reset every module global the verifier keeps.
        V._SEEN.clear()
        V._CACHE.clear()
        V._INFLIGHT.clear()
        V._CACHE_CFG = None
        V._FEED_STATE.update(
            {"since": 0, "last_error_at": None, "seeked_to_head": False,
             "last_good_at": time.time()}
        )
        self.addCleanup(lambda: setattr(V, "_CACHE_CFG", None))

    def call(self, token=TOKEN, **kw):
        return V.verify(
            method=kw.pop("htm", "GET"),
            url=URL,
            authorization=f"DPoP {token}",
            dpop=self.key.proof(token=token, **kw),
            issuer=self.stub.issuer,
            audience=STUB_AUDIENCE,
            introspection_secret=STUB_INTROSPECTION_SECRET,
        )

    def cache_on(self, **cfg):
        V._CACHE_CFG = {
            "issuer": self.stub.issuer, "feed_token": "t", "poll_interval": 5.0,
            "max_entries": 1000, "max_age": 3600.0, "max_feed_staleness": 10.0,
            "max_introspections_per_second": 1000.0, "stale_if_error": 60.0,
            **cfg,
        }
        with V._BUCKET_LOCK:
            V._BUCKET["tokens"] = float(
                V._CACHE_CFG["max_introspections_per_second"]
            )
            V._BUCKET["last_refill"] = time.time()

    # -- audience restriction (RFC 8707) ------------------------------------
    def test_rejects_a_token_whose_audience_is_a_different_resource_server(self):
        self.stub.tokens[TOKEN]["aud"] = "https://another-api.example"
        with self.assertRaises(V.DpopError) as caught:
            V.verify(
                method="GET", url=URL, authorization=f"DPoP {TOKEN}",
                dpop=self.key.proof(), issuer=self.stub.issuer, audience=STUB_AUDIENCE,
                introspection_secret=STUB_INTROSPECTION_SECRET,
            )
        self.assertEqual(caught.exception.status, 401)

    def test_verify_requires_the_resource_servers_own_audience(self):
        with self.assertRaises((TypeError, V.DpopError)):
            V.verify(
                method="GET", url=URL, authorization=f"DPoP {TOKEN}",
                dpop=self.key.proof(), issuer=self.stub.issuer,
            )

    # -- core checks that must never regress --------------------------------
    def test_verify_requires_an_introspection_secret(self):
        with self.assertRaisesRegex(TypeError, "introspection_secret"):
            V.verify(method="GET", url=URL, authorization=f"DPoP {TOKEN}",
                     dpop=self.key.proof(), issuer=self.stub.issuer,
                     audience=STUB_AUDIENCE)

    def test_rejected_introspection_credentials_are_a_500_not_an_outage(self):
        with self.assertRaises(V.DpopError) as ctx:
            V.verify(method="GET", url=URL, authorization=f"DPoP {TOKEN}",
                     dpop=self.key.proof(), issuer=self.stub.issuer,
                     audience=STUB_AUDIENCE, introspection_secret="not-the-secret")
        self.assertEqual(ctx.exception.status, 500)
        self.assertIn("credentials", str(ctx.exception))
        self.assertEqual(self.stub.introspect_unauthorized, 1)

    def test_accepts_a_valid_proof(self):
        self.assertEqual(self.call()["sub"], "subject-1")

    def test_rejects_a_proof_from_a_key_the_token_is_not_bound_to(self):
        attacker = Key()
        with self.assertRaisesRegex(V.DpopError, "bound to a different key"):
            V.verify(method="GET", url=URL, authorization=f"DPoP {TOKEN}",
                     dpop=attacker.proof(), issuer=self.stub.issuer,
                     audience=STUB_AUDIENCE,
                     introspection_secret=STUB_INTROSPECTION_SECRET)

    def test_rejects_bad_ath_htm_htu_and_replay(self):
        with self.assertRaisesRegex(V.DpopError, "ath"):
            self.call(over={"ath": b64u(b"wrong")})
        with self.assertRaisesRegex(V.DpopError, "htm"):
            self.call(over={"htm": "POST"})
        with self.assertRaisesRegex(V.DpopError, "htu"):
            self.call(over={"htu": "http://evil.test/notes"})
        proof = self.key.proof()
        kw = dict(method="GET", url=URL, authorization=f"DPoP {TOKEN}",
                  dpop=proof, issuer=self.stub.issuer, audience=STUB_AUDIENCE,
                     introspection_secret=STUB_INTROSPECTION_SECRET)
        V.verify(**kw)
        with self.assertRaisesRegex(V.DpopError, "replay"):
            V.verify(**kw)

    def test_rejects_header_keys_that_redirect_key_lookup(self):
        for bad in ("jku", "x5u", "x5c", "crit"):
            with self.assertRaisesRegex(V.DpopError, bad):
                self.call(header={bad: "x"})

    def test_accepts_both_alg_spellings(self):
        for alg in ("EdDSA", "Ed25519"):
            self.assertEqual(self.call(header={"alg": alg})["sub"], "subject-1", alg)

    # -- DEFECT: the replay sweep scanned the whole store every request ------
    def test_replay_sweep_stops_at_the_first_live_entry(self):
        # The distinguishing property, and the only one that separates the
        # amortized-O(1) sweep from the O(n) one it replaced: a LIVE entry
        # halts the sweep, so expired entries sitting behind it survive this
        # pass. A sweep that walks the whole store would delete them.
        #
        # That is sound because dicts preserve insertion order and every entry
        # takes the same fixed offset from a non-decreasing clock, so expiry is
        # non-decreasing in insertion order - an expired entry behind a live
        # one cannot occur in real operation. It is constructed here precisely
        # because it is the observable difference between the two algorithms.
        now = time.time()
        V._SEEN.clear()
        V._SEEN["live-at-the-front"] = now + 60
        V._SEEN["expired-behind-it"] = now - 1
        self.call()
        self.assertIn("live-at-the-front", V._SEEN)
        self.assertIn(
            "expired-behind-it", V._SEEN,
            "the sweep walked past a live entry - it is scanning the whole store",
        )

        # And it does still collect from the front.
        V._SEEN.clear()
        V._SEEN["expired-at-the-front"] = now - 1
        self.call()
        self.assertNotIn("expired-at-the-front", V._SEEN)

    # -- DEFECT: entries served past their age cap --------------------------
    def test_cache_entry_is_not_served_past_max_age(self):
        self.cache_on(max_age=0.05, poll_interval=600.0)
        self.call()
        base = self.stub.introspect_count
        self.call()
        self.assertEqual(self.stub.introspect_count, base, "should be a cache hit")
        time.sleep(0.12)
        self.call()
        self.assertGreater(self.stub.introspect_count, base,
                           "an entry older than max_age must be re-introspected")

    # -- DEFECT: staleness keyed on the last failure, so it never fired -----
    def test_feed_staleness_is_measured_from_the_last_success(self):
        # Long poll interval, short staleness bound: the correct rule fires,
        # the old one (keyed on the last error vs the poll interval) cannot.
        self.cache_on(poll_interval=2.0, max_feed_staleness=0.1, stale_if_error=0.0)
        self.call()
        base = self.stub.introspect_count
        self.call()
        self.assertEqual(self.stub.introspect_count, base, "healthy feed serves cache")
        V._FEED_STATE["last_good_at"] = time.time() - 5
        V._FEED_STATE["last_error_at"] = time.time()
        self.call()
        self.assertGreater(
            self.stub.introspect_count, base,
            "feed dead for 5s against a 0.1s bound - the cache must not be served",
        )

    # -- DEFECT: an unreachable issuer produced a generic error, not 503 ----
    def test_unreachable_issuer_raises_503(self):
        with self.assertRaises(V.DpopError) as cm:
            V.verify(method="GET", url=URL, authorization=f"DPoP {TOKEN}",
                     dpop=self.key.proof(), issuer="http://127.0.0.1:1",
                     audience=STUB_AUDIENCE,
                     introspection_secret=STUB_INTROSPECTION_SECRET)
        self.assertEqual(cm.exception.status, 503,
                         "an issuer outage is 503, never 500 and never 401")

    # -- DEFECT: no cap on this verifier's own issuer calls (the cascade) ---
    def test_introspection_budget_caps_the_fallback(self):
        self.cache_on(poll_interval=0.05, max_feed_staleness=0.05,
                      max_introspections_per_second=5.0, stale_if_error=60.0)
        with V._BUCKET_LOCK:
            V._BUCKET["tokens"] = 5.0
            V._BUCKET["last_refill"] = time.time()
        V._FEED_STATE["last_good_at"] = time.time() - 10  # feed long dead
        base = self.stub.introspect_count
        for i in range(40):
            tok = f"token-{i}"
            self.stub.add(tok, self.key)
            try:
                self.call(token=tok)
            except V.DpopError as e:
                self.assertEqual(e.status, 503, "shedding must be 503")
        spent = self.stub.introspect_count - base
        self.assertLessEqual(
            spent, 15,
            f"a 5/s budget admitted {spent} introspections for 40 tokens - not binding",
        )

    # -- the other half of the brake: bounded stale-if-error ----------------
    def test_stale_if_error_serves_within_bound_and_refuses_past_it(self):
        self.cache_on(poll_interval=0.05, max_feed_staleness=0.05,
                      max_introspections_per_second=1.0, stale_if_error=60.0)
        self.call()  # populate while healthy
        V._FEED_STATE["last_good_at"] = time.time() - 10
        with V._BUCKET_LOCK:
            V._BUCKET["tokens"] = 0.0  # budget gone
            V._BUCKET["last_refill"] = time.time()
        r = self.call()
        self.assertTrue(r.get("stale"), "a within-bound entry must be served stale")

        # Past the bound the same entry is refused instead.
        V._CACHE_CFG["stale_if_error"] = 0.0
        with V._BUCKET_LOCK:
            V._BUCKET["tokens"] = 0.0
            V._BUCKET["last_refill"] = time.time()
        with self.assertRaises(V.DpopError) as cm:
            self.call()
        self.assertEqual(cm.exception.status, 503)


if __name__ == "__main__":
    unittest.main(verbosity=2)
