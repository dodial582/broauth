"""Drive the SHIPPED verify_dpop.py, unmodified, against a REAL issuer's feed.

Used by crates/broauth-server/tests/feed_consumer_contract_tests.rs. Not a test
on its own: it lives outside test/ so `unittest discover` never collects it.

Protocol on stdio: prints "ready" once the consumer has seeked to the feed
head; reads one line, the target sequence number; prints one JSON line
{requests, cursor, reached} and exits. It observes only by wrapping
urllib.request.urlopen, which is how the consumer talks to the issuer.
"""
import io
import json
import os
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_dpop  # noqa: E402 - the shipped consumer, unmodified

ISSUER = os.environ["ISSUER"]
FEED_TOKEN = os.environ["FEED_TOKEN"]
REQUESTS = []
_real_urlopen = urllib.request.urlopen


class _Body:
    def __init__(self, data):
        self._data = data

    def read(self, *_):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def _recording_urlopen(req, *args, **kwargs):
    url = req.full_url if hasattr(req, "full_url") else req
    parsed = urlparse(url)
    query = parse_qs(parsed.query)
    entry = {
        "since": int(query.get("since", ["0"])[0]),
        "generation_sent": "generation" in query,
    }
    feed = parsed.path == "/v1/oidc/revocations"
    try:
        resp = _real_urlopen(req, *args, **kwargs)
    except urllib.error.HTTPError as e:
        data = e.read()
        if feed:
            entry["status"] = e.code
            try:
                entry["error"] = json.loads(data).get("error")
            except ValueError:
                pass
            REQUESTS.append(entry)
        raise urllib.error.HTTPError(e.url, e.code, e.msg, e.hdrs, io.BytesIO(data))
    with resp:
        data = resp.read()
    if feed:
        entry["status"] = 200
        try:
            entry["next_since"] = json.loads(data).get("next_since")
        except ValueError:
            pass
        REQUESTS.append(entry)
    return _Body(data)


urllib.request.urlopen = _recording_urlopen

verify_dpop.enable_cache(issuer=ISSUER, feed_token=FEED_TOKEN, poll_interval=0.1)
for _ in range(300):
    if verify_dpop._FEED_STATE.get("seeked_to_head"):
        break
    time.sleep(0.02)
print("ready", flush=True)

target = int(sys.stdin.readline())


def cursor():
    ok = [r for r in REQUESTS if r.get("status") == 200 and r.get("next_since") is not None]
    return ok[-1]["next_since"] if ok else 0


deadline = time.time() + 15
while time.time() < deadline and cursor() < target:
    time.sleep(0.05)

print(json.dumps({"requests": REQUESTS, "cursor": cursor(), "reached": cursor() >= target}), flush=True)
os._exit(0)
