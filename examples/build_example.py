"""Builds examples/signup.har, a small hand-made capture of a fictional signup page.

The hosts are made up (.example). The capture is synthetic on purpose, so it can
live in the repo; it mimics what a browser exports when a page sends typed text
to other hosts before submit.
"""
import base64
import hashlib
import json
import sys
from urllib.parse import quote

CANARY = "zebra.4242@example.com"


def entry(t, method, url, body=None, headers=None):
    req = {"method": method, "url": url, "headers": headers or []}
    if body is not None:
        req["postData"] = {"mimeType": "application/json", "text": body}
    return {"startedDateTime": "2026-12-04T10:00:%06.3fZ" % t, "request": req}


def build():
    sha = hashlib.sha256(CANARY.encode()).hexdigest()
    replay = base64.b64encode(json.dumps({"f": "email", "v": CANARY}).encode()).decode()
    return {"log": {"version": "1.2", "entries": [
        entry(0.0, "GET", "https://shop.example.org/signup"),
        entry(0.4, "GET", "https://cdn.shop.example.org/app.js"),
        entry(1.1, "GET", "https://fonts.fontcdn.example/css?family=Inter"),
        entry(6.2, "POST", "https://shop.example.org/api/draft",
              json.dumps({"email": CANARY})),
        entry(6.3, "GET", "https://collect.adtrack.example/c?e=%s&p=signup" % quote(CANARY)),
        entry(6.4, "POST", "https://pixel.metrics.example/v2/identify",
              json.dumps({"hashed_email": sha, "event": "field_blur"})),
        entry(7.0, "POST", "https://sessions.replay.example/ingest",
              json.dumps({"batch": replay})),
        entry(7.5, "GET", "https://shop.example.org/img/logo.png"),
    ]}}


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "examples/signup.har"
    with open(out, "w") as fh:
        json.dump(build(), fh, indent=2)
