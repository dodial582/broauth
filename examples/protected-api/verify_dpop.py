"""Verify a BroAuth DPoP-bound access token, in Python. Copy this file.

The same contract as `dpop-verifier.mjs` in this directory, in ~100 lines, so
the recipe is visibly language-independent. Only dependency beyond the stdlib
is `cryptography` (for Ed25519), which most Python services already have.

    from verify_dpop import verify, DpopError

    claims = verify(
        method=request.method,
        url="https://api.example.com" + request.path,  # the URL YOU serve at
        authorization=request.headers.get("Authorization"),
        dpop=request.headers.get("DPoP"),
        issuer="https://auth.example.com",
        audience="https://api.example.com",  # YOUR identifier, as clients request it
        introspection_secret=os.environ["BROAUTH_INTROSPECTION_SECRET"],  # registered with the issuer
    )
    claims["sub"]   # the authenticated subject

Checks, in order (RFC 9449 s7.1): Authorization: DPoP <token> present; proof is
a compact JWS with typ=dpop+jwt, alg EdDSA/Ed25519, an embedded public OKP jwk,
and none of jku/x5u/x5c/crit; signature verifies; htm matches; htu matches your
URL with query and fragment stripped; iat is fresh; jti is unseen; ath equals
base64url(sha256(token)); and finally the token introspects as active at the
issuer with a cnf.jkt equal to the RFC 7638 thumbprint of the proof's key, and
an aud equal to `audience` - this resource server's own identifier (RFC 8707).
Without the aud check, a token minted for any other API that trusts the same
issuer would be accepted here.

Does NOT check scopes - see the notes in dpop-verifier.mjs, which apply
identically here. THE REPLAY STORE IS PROCESS-LOCAL: `_SEEN` is a dict in
this process, which is wrong for more than one replica. Use Redis or a database
table with a TTL in production.
"""

import base64
import hashlib
import json
import math
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_SEEN: dict[str, float] = {}

# --------------------------------------------------------------------------
# OPTIONAL introspection cache, invalidated by the revocation feed.
#
# Off unless you call enable_cache(). The default path introspects every
# request, and THE IMMEDIATE-REVOCATION GUARANTEE BELONGS TO THAT PATH ALONE.
#
# REVOCATION LAG IS A FUNCTION OF poll_interval: a revoked subject keeps being
# accepted for at most one interval plus the time to serve the poll. There is
# no setting at which caching gives you what the uncached path gives you.
# --------------------------------------------------------------------------
_CACHE: dict[str, dict] = {}          # access token -> {sub, jkt, aud, exp}
_CACHE_CFG: dict | None = None
# `last_good_at` is when the feed was last known GOOD. The staleness check
# must key on that, not on the last error: a failing poll refreshes the error
# timestamp every interval, so "time since last error" never grows and the
# cache is served forever through an outage. Measured as a real defect in the
# Node verifier before this was fixed.
_FEED_STATE = {
    "since": 0,
    # The issuer's feed generation our cursor belongs to (a UUID string). It
    # refuses any since > 0 without it (409 feed_generation_mismatch): after a
    # restore the operator rotates it, and echoing the old one is how this
    # consumer is told to rebuild. Not the same thing as "generation" below,
    # which is this process's own cache-invalidation counter.
    "feed_generation": None,
    "last_error_at": None,
    "seeked_to_head": False,
    "last_good_at": time.time(),
}
_CACHE_LOCK = threading.Lock()
_POLL_LOCK = threading.RLock()
# Single-flight. Without it every concurrent request holding a token whose
# entry just expired introspects independently: measured at 30x amplification
# in the Node verifier, which blew through the issuer's service-protection
# bucket and produced user-visible failures while the AVERAGE rate looked
# fine. Port this if you port the file.
_INFLIGHT: dict[str, threading.Event] = {}
_INFLIGHT_LOCK = threading.Lock()
# Continuously-refilled token bucket over this verifier's own issuer calls.
_BUCKET = {"tokens": 0.0, "last_refill": time.time()}
_BUCKET_LOCK = threading.Lock()


def _spend_introspection_token():
    cap = _CACHE_CFG["max_introspections_per_second"]
    with _BUCKET_LOCK:
        now = time.time()
        _BUCKET["tokens"] = min(
            cap, _BUCKET["tokens"] + (now - _BUCKET["last_refill"]) * cap
        )
        _BUCKET["last_refill"] = now
        if _BUCKET["tokens"] < 1:
            return False
        _BUCKET["tokens"] -= 1
        return True


def enable_cache(
    *,
    issuer,
    feed_token,
    poll_interval=5.0,
    max_entries=10_000,
    max_age=3600.0,
    max_feed_staleness=None,
    max_introspections_per_second=20.0,
    stale_if_error=60.0,
):
    """Start caching introspection results, polling the revocation feed.

    Returns the poller thread (daemon). Call at most once per process.
    """
    global _CACHE_CFG
    _CACHE_CFG = {
        "issuer": issuer.rstrip("/"),
        "feed_token": feed_token,
        "poll_interval": poll_interval,
        "max_entries": max_entries,
        # Independent bound on cache reuse, in addition to token expiry
        # and feed invalidation. It does not prove publication completeness.
        "max_age": max_age,
        # How long the cache may outlive its last SUCCESSFUL poll - the
        # resource server's availability envelope. Two intervals: one missed
        # poll is a blip, two is an outage.
        "max_feed_staleness": max_feed_staleness or poll_interval * 2,
        # THE CASCADE BRAKE. When the feed dies this verifier stops trusting
        # its cache and introspects instead, raising its issuer load to its
        # full request rate. BroAuth's shared service-protection bucket
        # refills at 160/s, so past that the fallback sheds traffic belonging
        # to services that were never affected - measured, one resource server
        # falling back at 200 req/s pushed an untouched bystander from 100% to
        # 96.7%. Size so instances x this stays under the ceiling.
        "max_introspections_per_second": max_introspections_per_second,
        # RFC 5861 stale-if-error: when the issuer errors or the budget is
        # exhausted, a cached entry MAY satisfy the request, bounded by an
        # explicit limit on staleness. A deliberate security decision - the
        # alternative is 503, which during an issuer outage means the
        # deployment is down. Bounded in practice because during a total
        # issuer outage nobody can revoke anything either.
        "stale_if_error": stale_if_error,
    }
    with _BUCKET_LOCK:
        _BUCKET["tokens"] = 0.0
        _BUCKET["last_refill"] = time.time()

    def loop():
        while True:
            _poll_feed()
            time.sleep(poll_interval)

    t = threading.Thread(target=loop, daemon=True, name="broauth-revocation-feed")
    t.start()
    return t


def _serve_hit(hit, jkt, audience, stale, token):
    with _CACHE_LOCK:
        if (_CACHE.get(token) is not hit or hit.get("exp", 0) <= time.time()
                or time.time() - hit.get("cached_at", 0) > _CACHE_CFG["max_age"]):
            raise DpopError("cached access token is expired or invalidated")
        return _hit_claims(hit, jkt, audience, stale)


def _hit_claims(hit, jkt, audience, stale):
    if hit["jkt"] != jkt:
        raise DpopError("token is bound to a different key than signed this proof")
    # The cache is process-wide: a token cached by a verifier call for one
    # audience must never be served to a call for another.
    if hit.get("aud") != audience:
        raise DpopError("access token was issued for a different audience")
    return {
        "sub": hit["sub"],
        "jkt": jkt,
        "exp": hit.get("exp"),
        "cached": True,
        "stale": stale,
    }


def _drop_subject(sub):
    for token in [k for k, v in _CACHE.items() if v["sub"] == sub]:
        del _CACHE[token]


def _poll_feed():
    # Serializes cursor updates, including callers outside the daemon loop.
    with _POLL_LOCK:
        _poll_feed_page()


def _advance_generation():
    # Call while holding _CACHE_LOCK. Fences both insertion and fallback.
    _FEED_STATE["generation"] = _FEED_STATE.get("generation", 0) + 1


def _poll_feed_page():
    cfg = _CACHE_CFG
    if not cfg:
        return
    # Cold start: an empty cache has nothing for history to invalidate, and
    # draining a 24h feed is ~2.4M events - measured, it is shed by the
    # issuer's shared service-protection bucket after ~6s. Seek to the head
    # once instead. See dpop-verifier.mjs for the full note.
    if not _FEED_STATE["seeked_to_head"]:
        try:
            req = urllib.request.Request(
                f"{cfg['issuer']}/v1/oidc/revocations?since=0&limit=1",
                headers={"Authorization": f"Bearer {cfg['feed_token']}"},
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                head = json.loads(r.read())
            with _CACHE_LOCK:
                _advance_generation()
                _CACHE.clear()
                _FEED_STATE["since"] = head.get("newest_available") or 0
                _FEED_STATE["feed_generation"] = head.get("generation")
                _FEED_STATE["seeked_to_head"] = True
                _FEED_STATE["last_error_at"] = None
                _FEED_STATE["last_good_at"] = time.time()
            return
        except Exception:  # noqa: BLE001 - fall through to the normal path
            pass
    # A positive cursor is only meaningful within the generation it was read
    # in, so it always travels with that generation.
    generation_param = ""
    if _FEED_STATE["since"] > 0 and _FEED_STATE["feed_generation"]:
        generation_param = "&generation=" + urllib.parse.quote(_FEED_STATE["feed_generation"])
    try:
        req = urllib.request.Request(
            f"{cfg['issuer']}/v1/oidc/revocations?since={_FEED_STATE['since']}&limit=1000{generation_param}",
            headers={"Authorization": f"Bearer {cfg['feed_token']}"},
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            body = json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 409:
            # Feed moved backwards or was rotated to a new generation -
            # restored from a backup older than our cursor. Everything cached
            # may be stale in the unsafe direction.
            with _CACHE_LOCK:
                _advance_generation()
                _CACHE.clear()
                _FEED_STATE["since"] = 0
                _FEED_STATE["feed_generation"] = None
                # Not re-seeking: the cache was dropped, so every event from
                # here matters and must be read in order.
                _FEED_STATE["seeked_to_head"] = True
                _FEED_STATE["last_error_at"] = None
            _FEED_STATE["last_good_at"] = time.time()
            return
        if e.code == 404:
            _FEED_STATE["last_error_at"] = time.time()
            return
        _FEED_STATE["last_error_at"] = time.time()
        return
    except Exception:  # noqa: BLE001 - a feed outage must not kill the server
        _FEED_STATE["last_error_at"] = time.time()
        return

    with _CACHE_LOCK:
        # A successful since=0 page can start after rolled-back sequence
        # allocations. Use the issuer's 409, not integer gaps, to rebuild.
        if body.get("events"):
            _advance_generation()
        for e in body.get("events", []):
            _drop_subject(e["subject_id"])
        _FEED_STATE["since"] = body.get("next_since", _FEED_STATE["since"])
        _FEED_STATE["feed_generation"] = body.get("generation") or _FEED_STATE["feed_generation"]
        _FEED_STATE["last_error_at"] = None
        _FEED_STATE["last_good_at"] = time.time()
    if body.get("has_more"):
        _poll_feed()


class DpopError(Exception):
    def __init__(self, message: str, status: int = 401):
        super().__init__(message)
        self.status = status


def _b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _thumbprint(jwk: dict) -> str:
    """RFC 7638: canonical JSON, required members only, lexicographic order.

    The required set differs per key type - OKP is {crv,kty,x}, EC is
    {crv,kty,x,y}. Getting it wrong yields a thumbprint that can never match
    the issuer's cnf.jkt.
    """
    members = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}
    if jwk["kty"] == "EC":
        members["y"] = jwk["y"]
    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True)
    return _b64u(hashlib.sha256(canonical.encode()).digest())


def _basic_auth(client_id: str, secret: str) -> str:
    """RFC 6749 §2.3.1: each part form-urlencoded, then base64 of "id:secret"."""
    enc = lambda v: urllib.parse.quote_plus(v, safe="")  # noqa: E731
    return "Basic " + base64.b64encode(f"{enc(client_id)}:{enc(secret)}".encode()).decode()


def _introspect(issuer: str, token: str, audience: str, secret: str, timeout: float) -> dict:
    # `resource` lets the issuer refuse another audience's token itself; `aud`
    # is still checked by the caller, so this never depends on the issuer.
    body = urllib.parse.urlencode(
        {"token": token, "token_type_hint": "access_token", "resource": audience}
    ).encode()
    req = urllib.request.Request(
        f"{issuer}/v1/oidc/introspect",
        data=body,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            # RFC 7662 §4: the issuer only answers authenticated resource servers.
            "authorization": _basic_auth(audience, secret),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        # 401 = the issuer rejected THIS server's credentials: a
        # misconfiguration here, not an outage (503 invites retries) and not
        # the caller's fault (401 would send them to re-authenticate).
        if e.code == 401:
            raise DpopError(
                "introspection refused this resource server's credentials", status=500
            ) from e
        raise DpopError(f"introspection failed: {e}", status=503) from e
    except Exception as e:  # noqa: BLE001
        raise DpopError(f"introspection failed: {e}", status=503) from e


def verify(*, method, url, authorization, dpop, issuer, audience,
           introspection_secret=None, max_age_seconds=60):
    if not isinstance(audience, str) or not audience:
        raise TypeError(
            "verify requires audience: this resource server's own identifier. "
            "Without it, tokens issued for any other resource server would be accepted."
        )
    if not isinstance(introspection_secret, str) or not introspection_secret:
        raise TypeError(
            "verify requires introspection_secret: the issuer refuses introspection "
            "from unauthenticated resource servers (RFC 7662 §4)."
        )
    if not authorization or not authorization.lower().startswith("dpop "):
        raise DpopError("missing or malformed Authorization: DPoP header")
    token = authorization.split(None, 1)[1].strip()
    if not dpop:
        raise DpopError("missing DPoP proof header")

    parts = dpop.split(".")
    if len(parts) != 3:
        raise DpopError("DPoP proof is not a compact JWS")
    try:
        header = json.loads(_b64u_decode(parts[0]))
        claims = json.loads(_b64u_decode(parts[1]))
    except Exception as e:  # noqa: BLE001
        raise DpopError("DPoP proof header or payload is not JSON") from e

    if header.get("typ") != "dpop+jwt":
        raise DpopError(f"unexpected typ {header.get('typ')}")
    for forbidden in ("jku", "x5u", "x5c", "crit"):
        if forbidden in header:
            raise DpopError(f"header must not carry {forbidden}")
    jwk = header.get("jwk") or {}
    if "x" not in jwk:
        raise DpopError("DPoP proof must embed a public jwk")
    # RFC 9449 4.3 item 7.
    if "d" in jwk:
        raise DpopError("jwk must not contain private key material")

    # alg is checked TOGETHER with kty and crv, never alone: an alg that
    # disagrees with its own key type is rejected rather than reinterpreted as
    # whichever branch parses. Two families, because BroAuth accepts two and a
    # verifier less capable than its issuer is a trap - openid-client's
    # randomDPoPKeyPair() defaults to ES256 without consulting discovery.
    alg, kty, crv = header.get("alg"), jwk.get("kty"), jwk.get("crv")
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    signature = _b64u_decode(parts[2])
    try:
        if alg in ("EdDSA", "Ed25519") and kty == "OKP" and crv == "Ed25519":
            Ed25519PublicKey.from_public_bytes(_b64u_decode(jwk["x"])).verify(
                signature, signing_input
            )
        elif alg == "ES256" and kty == "EC" and crv == "P-256":
            if "y" not in jwk:
                raise DpopError("an EC jwk must carry both x and y")
            x = _b64u_decode(jwk["x"])
            y = _b64u_decode(jwk["y"])
            if len(x) != 32 or len(y) != 32:
                raise DpopError("P-256 coordinates must be 32 bytes each")
            pub = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
            ).public_key()
            # JWS ECDSA signatures are raw R||S (RFC 7515 3.4), 64 bytes for
            # P-256. `cryptography` verifies DER-encoded signatures, so the
            # two halves must be re-encoded. Skipping this conversion is the
            # classic way an ES256 verifier rejects every valid proof.
            if len(signature) != 64:
                raise DpopError("an ES256 JWS signature is 64 bytes of raw R||S")
            der = asym_utils.encode_dss_signature(
                int.from_bytes(signature[:32], "big"),
                int.from_bytes(signature[32:], "big"),
            )
            pub.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
        else:
            raise DpopError(
                f"unsupported alg/key combination: alg={alg} kty={kty} crv={crv}"
            )
    except InvalidSignature as e:
        raise DpopError("DPoP proof signature does not verify") from e

    if claims.get("htm") != method:
        raise DpopError(f"htm {claims.get('htm')} does not match {method}")
    parsed = urllib.parse.urlsplit(url)
    htu = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    if claims.get("htu") != htu:
        raise DpopError(f"htu {claims.get('htu')} does not match {htu}")

    now = time.time()
    iat = claims.get("iat")
    if not isinstance(iat, int):
        raise DpopError("iat missing")
    if iat > now + 5:
        raise DpopError("iat is in the future")
    if now - iat > max_age_seconds:
        raise DpopError("DPoP proof is stale")

    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        raise DpopError("jti missing")
    # Stop at the first live entry: dicts preserve insertion order and every
    # entry uses the same fixed offset from a non-decreasing clock, so expiry
    # is non-decreasing in insertion order. Sweeping the whole store per
    # request makes cost grow with elapsed time - see the note in
    # dpop-verifier.mjs for the measurement that found it.
    for seen in list(_SEEN):
        if _SEEN[seen] > now:
            break
        del _SEEN[seen]
    if jti in _SEEN:
        raise DpopError("DPoP proof replayed")
    _SEEN[jti] = now + max_age_seconds

    if claims.get("ath") != _b64u(hashlib.sha256(token.encode()).digest()):
        raise DpopError("ath does not match the presented access token")

    jkt = _thumbprint(jwk)

    if _CACHE_CFG is not None:
        # Refuse to serve from a cache we can no longer invalidate: a feed
        # down beyond the configured staleness window may hide revocations.
        feed_stale = (
            time.time() - _FEED_STATE["last_good_at"]
            > _CACHE_CFG["max_feed_staleness"]
        )
        with _CACHE_LOCK:
            hit = _CACHE.get(token)
        if hit and hit.get("exp") and hit["exp"] <= time.time():
            with _CACHE_LOCK:
                _CACHE.pop(token, None)
            hit = None
        if hit and (time.time() - hit.get("cached_at", 0)) > _CACHE_CFG["max_age"]:
            hit = None

        # Normal path: the feed is current, so the cache is invalidatable and
        # an entry is as good as a fresh check.
        if hit and not feed_stale:
            return _serve_hit(hit, jkt, audience, False, token)
        # Feed stale: prefer a real introspection - authoritative, and during
        # a feed-only outage still available - but only within budget. Without
        # the budget this is the branch that floods the issuer with one call
        # per request and sheds every other service's traffic.
        if hit and not _spend_introspection_token():
            stale_for = time.time() - hit.get("verified_at", 0)
            if stale_for <= _CACHE_CFG["stale_if_error"]:
                return _serve_hit(hit, jkt, audience, True, token)
            raise DpopError(
                f"introspection budget exhausted and cached entry is "
                f"{int(stale_for)}s stale",
                status=503,
            )
        if not hit and not _spend_introspection_token():
            raise DpopError(
                "introspection budget exhausted, no cached entry", status=503
            )

    if _CACHE_CFG is not None:
        # Coalesce: if another thread is already introspecting this token,
        # wait for it and then re-read the cache instead of asking again.
        with _INFLIGHT_LOCK:
            waiter = _INFLIGHT.get(token)
            leader = waiter is None
            if leader:
                waiter = threading.Event()
                _INFLIGHT[token] = waiter
        if not leader:
            waiter.wait(timeout=5.0)
            with _CACHE_LOCK:
                hit = _CACHE.get(token)
            if hit and hit["jkt"] == jkt and hit.get("aud") == audience:
                return _serve_hit(hit, jkt, audience, False, token)
        with _CACHE_LOCK:
            generation = _FEED_STATE.get("generation", 0)
        try:
            info = _introspect(issuer, token, audience, introspection_secret, timeout=5.0)
        except DpopError:
            with _CACHE_LOCK:
                if generation != _FEED_STATE.get("generation", 0):
                    raise DpopError("revocation feed changed during introspection; retry", 503)
            # RFC 5861 stale-if-error: the issuer errored, so a
            # bounded-stale entry satisfies the request rather than failing.
            if hit and time.time() - hit.get("verified_at", 0) <= _CACHE_CFG["stale_if_error"]:
                return _serve_hit(hit, jkt, audience, True, token)
            raise
        finally:
            if leader:
                with _INFLIGHT_LOCK:
                    _INFLIGHT.pop(token, None)
                waiter.set()
    else:
        info = _introspect(issuer, token, audience, introspection_secret, timeout=5.0)
    if not info.get("active"):
        raise DpopError("access token is not active")
    exp = info.get("exp")
    if not isinstance(exp, (int, float)) or not math.isfinite(exp) or exp <= time.time():
        raise DpopError("access token is expired")
    if (info.get("cnf") or {}).get("jkt") != jkt:
        raise DpopError("token is bound to a different key than signed this proof")
    if info.get("aud") != audience:
        raise DpopError("access token was issued for a different audience")

    if _CACHE_CFG is not None:
        with _CACHE_LOCK:
            if generation != _FEED_STATE.get("generation", 0):
                raise DpopError("revocation feed changed during introspection; retry", 503)
            if len(_CACHE) >= _CACHE_CFG["max_entries"]:
                _CACHE.clear()
            _CACHE[token] = {
                "sub": info.get("sub"),
                "jkt": jkt,
                "aud": audience,
                "exp": info.get("exp"),
                "cached_at": time.time(),
                "verified_at": time.time(),
            }

    return {"sub": info.get("sub"), "jkt": jkt, "exp": info.get("exp"), "cached": False}
