"""Search a HAR capture for a canary string, in plain form or disguised."""
import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus, urlsplit

HASHES = ("md5", "sha1", "sha256")
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
# Second-level suffixes where the registrable domain has three labels.
_SLD = {"co", "com", "org", "net", "gov", "ac", "edu"}


@dataclass
class Hit:
    host: str
    method: str
    url: str
    where: str      # url, body, header:<name>
    how: str        # plain, urlenc, base64, hex, md5, sha1, sha256
    third_party: bool
    at_ms: float    # offset from the first request


def site_of(host):
    """Cheap registrable-domain guess (no public suffix list, no dependency)."""
    labels = host.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels[-1]) == 2 and labels[-2] in _SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def variants(canary):
    """Every form of the canary that a script could send instead of the raw text."""
    out = {}
    seen = {canary, canary.strip().lower()}
    for base in sorted(seen):
        raw = base.encode()
        out.setdefault(base, "plain")
        out.setdefault(base.encode().hex(), "hex")
        out.setdefault(base64.b64encode(raw).decode().rstrip("="), "base64")
        out.setdefault(base64.urlsafe_b64encode(raw).decode().rstrip("="), "base64")
        for name in HASHES:
            out.setdefault(hashlib.new(name, raw).hexdigest(), name)
    return out


def _decoded_views(text):
    """The text itself, URL-decoded, and any base64 tokens decoded."""
    views = [(text, None)]
    plus = unquote_plus(text)
    if plus != text:
        views.append((plus, "urlenc"))
    for token in _B64_TOKEN.findall(text):
        pad = token + "=" * (-len(token) % 4)
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = fn(pad)
            except (binascii.Error, ValueError):
                continue
            try:
                views.append((raw.decode("utf-8"), "base64"))
            except UnicodeDecodeError:
                pass
    return views


def find_in(text, table):
    """Return the 'how' label of the first variant found in text, or None."""
    needles = [(n.lower(), how) for n, how in table.items()]
    for view, tag in _decoded_views(text):
        low = view.lower()
        for needle, how in needles:
            if needle in low:
                return tag if tag and how == "plain" else how
    return None


_ISO = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?"
    r"(?:([Zz])|([+-])(\d{2}):?(\d{2}))?")


def _timestamp(entry):
    """Epoch milliseconds of startedDateTime (no zone means UTC), None if missing or invalid."""
    text = entry.get("startedDateTime")
    m = _ISO.match(text) if isinstance(text, str) else None
    if not m:
        return None
    y, mo, d, h, mi, se, frac, _z, sign, oh, om = m.groups()
    try:
        tz = timezone.utc
        if sign:
            delta = timedelta(hours=int(oh), minutes=int(om))
            tz = timezone(delta if sign == "+" else -delta)
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(se), tzinfo=tz)
    except (ValueError, OverflowError):
        return None
    ms = int((frac or "0").ljust(3, "0")[:3])
    return dt.timestamp() * 1000.0 + ms


def entries_of(har):
    """Return log.entries of a parsed HAR, or raise ValueError if the shape is wrong."""
    log = har.get("log") if isinstance(har, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError("not a HAR file (no log.entries list)")
    for i, e in enumerate(entries):
        req = e.get("request") if isinstance(e, dict) else None
        if not isinstance(req, dict) or not isinstance(req.get("url"), str):
            raise ValueError("log.entries[%d] has no request.url" % i)
    return entries


def _offset(entry, t0):
    ts = _timestamp(entry)
    return 0.0 if ts is None or t0 is None else ts - t0


def scan(har, canary, ignore=()):
    """Return the list of Hit found in a parsed HAR document.

    at_ms is the offset from the first dated request; 0.0 for a request without a valid date.
    """
    entries = entries_of(har)
    if not entries:
        return []
    ignore = [i.strip().strip(".").lower() for i in ignore]
    ignore = [i for i in ignore if i]
    table = variants(canary)
    first_host = urlsplit(entries[0]["request"]["url"]).hostname or ""
    mine = site_of(first_host)
    t0 = next((t for t in map(_timestamp, entries) if t is not None), None)
    hits = []
    for e in entries:
        req = e["request"]
        parts = urlsplit(req["url"])
        host = parts.hostname or ""
        if any(host == i or host.endswith("." + i) for i in ignore):
            continue
        places = [("url", req["url"])]
        body = req.get("postData") or {}
        if body.get("text"):
            places.append(("body", body["text"]))
        for p in body.get("params") or []:
            places.append(("body", "%s=%s" % (p.get("name", ""), p.get("value", ""))))
        for h in req.get("headers") or []:
            if h.get("name", "").lower() in ("referer", "host", "user-agent"):
                continue
            places.append(("header:" + h.get("name", ""), h.get("value", "")))
        for where, text in places:
            how = find_in(text, table)
            if how:
                hits.append(Hit(host, req.get("method", "GET"), req["url"], where, how,
                                site_of(host) != mine, _offset(e, t0)))
                break
    return hits


def load(path):
    with open(path, encoding="utf-8") as fh:
        har = json.load(fh)
    entries_of(har)
    return har
