import argparse
import json
import sys

from . import __version__
from .core import load, scan

RED, YEL, DIM, OFF = "\033[31m", "\033[33m", "\033[2m", "\033[0m"


def render(hits, color):
    def c(code, s):
        return code + s + OFF if color else s

    if not hits:
        return "Nobody received your canary. Nothing left the page before submit."
    lines = []
    for h in hits:
        tag = c(RED, "LEAK ") if h.third_party else c(YEL, "own  ")
        lines.append("%s %-28s %-4s %-14s %-9s +%.1fs" % (
            tag, h.host, h.method, h.where, h.how, h.at_ms / 1000))
    third = {h.host for h in hits if h.third_party}
    lines.append("")
    if third:
        lines.append("%d third-party host%s got your text before you pressed submit."
                     % (len(third), "" if len(third) == 1 else "s"))
    else:
        lines.append(c(DIM, "Only the site itself saw your text (own = same site)."))
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="snitchd",
        description="Find who receives the text you typed in a form, from a HAR export.")
    p.add_argument("har", help="HAR file exported from your browser's network tab")
    p.add_argument("--canary", required=True,
                   help="the exact fake text you typed in the field (never press submit)")
    p.add_argument("--ignore", action="append", default=[], metavar="HOST",
                   help="skip this host and its subdomains (repeatable)")
    p.add_argument("--json", action="store_true", help="print JSON instead of a table")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    if len(a.canary.strip()) < 6:
        p.error("canary is too short, use something unique such as zebra.4242@example.com")
    try:
        hits = scan(load(a.har), a.canary, a.ignore)
    except (OSError, ValueError, KeyError) as exc:
        print("snitchd: cannot read %s: %s" % (a.har, exc), file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps([h.__dict__ for h in hits], indent=2))
    else:
        print(render(hits, sys.stdout.isatty()))
    return 1 if any(h.third_party for h in hits) else 0
