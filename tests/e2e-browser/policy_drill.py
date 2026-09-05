#!/usr/bin/env python3
"""Live end-to-end falsification of the Wasm authorization policy.

Drives the REAL HTTP stack (nginx TLS -> broauth-server -> Postgres/signers)
with a REAL DPoP-bound access token, and measures what the server does when the
policy behind it is swapped for a hostile one.

The whole point is the second half: a policy that never returns must produce a
bounded 403, not a hung request, not a 5xx, and above all not a 200.

Usage: policy_drill.py <state.json> <label> [requests]

`state.json` comes from the Rust half, which owns the OPAQUE client:
    BROAUTH_DRILL_BASE=https://localhost:8443 BROAUTH_DRILL_FILE=state.json \
      cargo test --test operability_drills -- --ignored --exact drill_seed
"""
import base64, hashlib, json, secrets, ssl, statistics, sys, time
import urllib.error, urllib.request

BASE = "https://localhost:8443"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def dpop(seed_b64, htm, htu, ath=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    seed = base64.urlsafe_b64decode(seed_b64 + "=" * (-len(seed_b64) % 4))
    k = Ed25519PrivateKey.from_private_bytes(seed)
    pub = k.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    hdr = b64u(
        json.dumps(
            {
                "alg": "EdDSA",
                "typ": "dpop+jwt",
                "jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64u(pub)},
            }
        ).encode()
    )
    payload = {"htm": htm, "htu": htu, "iat": int(time.time()), "jti": secrets.token_hex(16)}
    if ath:
        payload["ath"] = ath
    pay = b64u(json.dumps(payload).encode())
    return f"{hdr}.{pay}.{b64u(k.sign(f'{hdr}.{pay}'.encode()))}"


def call_me(st):
    """One GET /v1/me with a fresh, valid DPoP proof. Returns (status, ms, body)."""
    ath = b64u(hashlib.sha256(st["session_id"].encode()).digest())
    req = urllib.request.Request(
        BASE + "/v1/me",
        headers={
            "Authorization": f"DPoP {st['session_id']}",
            "DPoP": dpop(st["login_key_seed"], "GET", "/v1/me", ath),
        },
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
            body = r.read().decode()[:200]
            return r.status, (time.perf_counter() - started) * 1000, body
    except urllib.error.HTTPError as e:
        body = e.read().decode()[:200]
        return e.code, (time.perf_counter() - started) * 1000, body
    except Exception as e:  # noqa: BLE001
        return 0, (time.perf_counter() - started) * 1000, f"transport error: {e}"


def main():
    path, label = sys.argv[1], sys.argv[2]
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    st = json.load(open(path))

    results = [call_me(st) for _ in range(n)]
    statuses = [r[0] for r in results]
    times = [r[1] for r in results]

    print(f"\n=== {label} ===")
    print(f"requests           : {n}")
    print(f"status codes       : {sorted(set(statuses))}")
    for code in sorted(set(statuses)):
        print(f"  {code}: {statuses.count(code)}")
    print(f"latency min/med/max: {min(times):.1f} / {statistics.median(times):.1f} / {max(times):.1f} ms")
    print(f"first body         : {results[0][2]}")
    # Machine-readable line so the caller can assert without re-parsing prose.
    print(
        "RESULT "
        + json.dumps(
            {
                "label": label,
                "statuses": statuses,
                "min_ms": round(min(times), 2),
                "median_ms": round(statistics.median(times), 2),
                "max_ms": round(max(times), 2),
            }
        )
    )


if __name__ == "__main__":
    main()
