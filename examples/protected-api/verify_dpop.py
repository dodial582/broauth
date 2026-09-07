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
    )
    claims["sub"]   # the authenticated subject

Checks, in order (RFC 9449 s7.1): Authorization: DPoP <token> present; proof is
a compact JWS with typ=dpop+jwt, alg EdDSA/Ed25519, an embedded public OKP jwk,
and none of jku/x5u/x5c/crit; signature verifies; htm matches; htu matches your
URL with query and fragment stripped; iat is fresh; jti is unseen; ath equals
base64url(sha256(token)); and finally the token introspects as active at the
issuer with a cnf.jkt equal to the RFC 7638 thumbprint of the proof's key.

Does NOT check scopes or audience - see the notes in dpop-verifier.mjs, which
apply identically here. THE REPLAY STORE IS PROCESS-LOCAL: `_SEEN` is a dict in
this process, which is wrong for more than one replica. Use Redis or a database
table with a TTL in production.
"""

import base64
import hashlib
import json
import time
import urllib.parse
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_SEEN: dict[str, float] = {}


class DpopError(Exception):
    def __init__(self, message: str, status: int = 401):
        super().__init__(message)
        self.status = status


def _b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _thumbprint(jwk: dict) -> str:
    """RFC 7638: canonical JSON, required members only, lexicographic order."""
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]},
        separators=(",", ":"),
        sort_keys=True,
    )
    return _b64u(hashlib.sha256(canonical.encode()).digest())


def _introspect(issuer: str, token: str, timeout: float) -> dict:
    body = urllib.parse.urlencode(
        {"token": token, "token_type_hint": "access_token"}
    ).encode()
    req = urllib.request.Request(
        f"{issuer}/v1/oidc/introspect",
        data=body,
        headers={"content-type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception as e:  # noqa: BLE001
        raise DpopError(f"introspection failed: {e}", status=503) from e


def verify(*, method, url, authorization, dpop, issuer, max_age_seconds=60):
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
    # Both spellings appear in the wild for Ed25519 JWS; accept either.
    if header.get("alg") not in ("EdDSA", "Ed25519"):
        raise DpopError(f"unexpected alg {header.get('alg')}")
    for forbidden in ("jku", "x5u", "x5c", "crit"):
        if forbidden in header:
            raise DpopError(f"header must not carry {forbidden}")
    jwk = header.get("jwk") or {}
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or "x" not in jwk:
        raise DpopError("DPoP proof must embed a public Ed25519 OKP jwk")
    if "d" in jwk:
        raise DpopError("jwk must not contain private key material")

    try:
        Ed25519PublicKey.from_public_bytes(_b64u_decode(jwk["x"])).verify(
            _b64u_decode(parts[2]), f"{parts[0]}.{parts[1]}".encode()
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
    for seen, expiry in list(_SEEN.items()):
        if expiry <= now:
            del _SEEN[seen]
    if jti in _SEEN:
        raise DpopError("DPoP proof replayed")
    _SEEN[jti] = now + max_age_seconds

    if claims.get("ath") != _b64u(hashlib.sha256(token.encode()).digest()):
        raise DpopError("ath does not match the presented access token")

    info = _introspect(issuer, token, timeout=5.0)
    if not info.get("active"):
        raise DpopError("access token is not active")
    if (info.get("cnf") or {}).get("jkt") != _thumbprint(jwk):
        raise DpopError("token is bound to a different key than signed this proof")

    return {"sub": info.get("sub"), "jkt": _thumbprint(jwk), "exp": info.get("exp")}
