import base64
import hashlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "examples"))
from build_example import CANARY, build  # noqa: E402

from snitchd.cli import main  # noqa: E402
from snitchd.core import scan, site_of, variants  # noqa: E402

HAR = os.path.join(os.path.dirname(__file__), "..", "examples", "signup.har")


def test_example_finds_three_third_parties_and_one_own():
    hits = scan(build(), CANARY)
    third = {h.host: h.how for h in hits if h.third_party}
    assert third == {"collect.adtrack.example": "urlenc",
                     "pixel.metrics.example": "sha256",
                     "sessions.replay.example": "base64"}
    assert [h.host for h in hits if not h.third_party] == ["shop.example.org"]


def test_offsets_are_relative_to_first_request():
    assert scan(build(), CANARY)[0].at_ms == pytest.approx(6200, abs=1)


def test_clean_capture_has_no_hit():
    har = build()
    har["log"]["entries"] = har["log"]["entries"][:3]
    assert scan(har, CANARY) == []


def test_ignore_host_and_subdomain():
    hits = scan(build(), CANARY, ignore=["metrics.example"])
    assert "pixel.metrics.example" not in {h.host for h in hits}


def test_case_and_trim_before_hash():
    har = {"log": {"entries": [
        {"request": {"method": "GET", "url": "https://a.example/", "headers": []}},
        {"request": {"method": "POST", "url": "https://t.example/x", "headers": [],
                     "postData": {"text": hashlib.md5(b"bob@example.com").hexdigest()}}},
    ]}}
    hits = scan(har, "  Bob@Example.com ")
    assert [(h.host, h.how) for h in hits] == [("t.example", "md5")]


def test_form_params_and_headers_are_searched():
    har = {"log": {"entries": [
        {"request": {"method": "GET", "url": "https://a.example/", "headers": []}},
        {"request": {"method": "POST", "url": "https://t.example/x",
                     "headers": [{"name": "X-User", "value": CANARY}]}},
        {"request": {"method": "POST", "url": "https://u.example/x", "headers": [],
                     "postData": {"params": [{"name": "m", "value": CANARY}]}}},
    ]}}
    assert [h.where for h in scan(har, CANARY)] == ["header:X-User", "body"]


def test_site_of():
    assert site_of("a.b.shop.example.org") == "example.org"
    assert site_of("www.bbc.co.uk") == "bbc.co.uk"
    assert site_of("localhost") == "localhost"


def test_variants_cover_hashes_and_base64():
    v = variants("abcdef@x.io")
    assert hashlib.sha1(b"abcdef@x.io").hexdigest() in v
    assert base64.b64encode(b"abcdef@x.io").decode().rstrip("=") in v


def test_cli_exit_codes(capsys, tmp_path):
    assert main([HAR, "--canary", CANARY]) == 1
    assert "LEAK" in capsys.readouterr().out
    assert main([HAR, "--canary", "nobody.typed.this@example.net"]) == 0
    assert main([str(tmp_path / "missing.har"), "--canary", CANARY]) == 2
    capsys.readouterr()
    assert main([HAR, "--canary", CANARY, "--json"]) == 1
    assert len(json.loads(capsys.readouterr().out)) == 4


def test_short_canary_rejected():
    with pytest.raises(SystemExit):
        main([HAR, "--canary", "abc"])


def _offset(first, second):
    har = build()
    har["log"]["entries"] = har["log"]["entries"][:1] + [
        dict(har["log"]["entries"][3]), ]
    har["log"]["entries"][0]["startedDateTime"] = first
    har["log"]["entries"][1]["startedDateTime"] = second
    return scan(har, CANARY)[0].at_ms


@pytest.mark.parametrize("first,second,expected", [
    ("2026-04-30T10:00:00Z", "2026-05-01T10:00:00Z", 86400000),
    ("2026-12-31T23:59:59.500Z", "2027-01-01T00:00:00.250Z", 750),
    ("2028-02-28T12:00:00Z", "2028-03-01T12:00:00Z", 2 * 86400000),
    ("2026-12-04T10:00:00+02:00", "2026-12-04T09:00:00Z", 3600000),
    ("2026-12-04T10:00:00-0500", "2026-12-04T10:00:01Z", -17999000),
    ("2026-12-04T10:00:00", "2026-12-04T10:00:02.5Z", 2500),
])
def test_offsets_use_real_calendar_and_timezone(first, second, expected):
    assert _offset(first, second) == pytest.approx(expected, abs=1)


def test_invalid_timestamp_counts_as_zero():
    assert _offset("2026-13-45T10:00:00Z", "2026-13-45T10:00:00Z") == 0.0
    assert _offset("", "") == 0.0


@pytest.mark.parametrize("bad", [
    "2024-04-30T10:00:00+25:00",
    "2024-04-30T10:00:00+24:00",
    "0000-01-01T00:00:00Z",
])
def test_out_of_range_timestamp_counts_as_zero(bad):
    assert _offset(bad, bad) == 0.0


@pytest.mark.parametrize("doc", ["[]", "{}", '{"log": []}', '{"log": {"entries": {}}}',
                                 '{"log": {"entries": [1]}}', '{"log": {"entries": [{}]}}'])
def test_wrong_shaped_har_is_cannot_read(doc, capsys, tmp_path):
    f = tmp_path / "a.har"
    f.write_text(doc)
    assert main([str(f), "--canary", CANARY]) == 2
    assert "snitchd: cannot read" in capsys.readouterr().err


def test_offset_starts_at_first_valid_date():
    har = build()
    ents = har["log"]["entries"]
    ents[0]["startedDateTime"] = "garbage"
    ents[1]["startedDateTime"] = "2026-12-04T10:00:00Z"
    ents[2]["startedDateTime"] = "2026-12-04T10:00:05Z"
    hits = scan(har, CANARY)
    assert hits and all(-1 <= h.at_ms / 1000 <= 3600 for h in hits)


def test_undated_entry_gets_zero_offset():
    har = build()
    del har["log"]["entries"][0]["startedDateTime"]
    assert all(h.at_ms < 3600000 for h in scan(har, CANARY))


def test_ignore_is_case_insensitive():
    assert scan(build(), CANARY, ignore=["Metrics.Example "]) == scan(build(), CANARY, ignore=["metrics.example"])
    assert len(scan(build(), CANARY, ignore=["METRICS.EXAMPLE"])) < len(scan(build(), CANARY))
