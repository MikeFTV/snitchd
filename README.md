# snitchd

snitchd tells you which companies receive the text you type into a web form, even if you never press submit.

![demo](docs/demo.gif)

## The problem

Many sign-up and checkout pages send what you type to other companies while you are still typing, field by field. A write-up that reached the top of Hacker News on 4 December 2026 describes forms that collect data without any click on submit. You can see this in your browser's network tab, but a real request is buried among hundreds of others, and trackers often send a hash or a base64 blob instead of your plain text, so searching for your email finds nothing.

snitchd does that search for you. It looks for your text in every request, in plain form and in the usual disguises.

![capture](docs/capture.png)

## Install

```
pip install git+https://github.com/MikeFTV/snitchd
```

Python 3.9 or newer. No other dependency, no account.

## Try it now (no browser needed)

The repo ships a small made-up capture of a fictional signup page (`examples/signup.har`, built by `examples/build_example.py`; the hosts end in `.example`, it is not a real site). After cloning the repo:

```
snitchd examples/signup.har --canary "zebra.4242@example.com"
```

Output:

```
own   shop.example.org             POST body           plain     +6.2s
LEAK  collect.adtrack.example      GET  url            urlenc    +6.3s
LEAK  pixel.metrics.example        POST body           sha256    +6.4s
LEAK  sessions.replay.example      POST body           base64    +7.0s

3 third-party hosts got your text before you pressed submit.
```

Each line is one request that carried your text: who got it, the HTTP method, where it was hidden (url, body, or a header), how it was disguised, and how many seconds after the first request it left. `own` means the same site as the page, `LEAK` means another site.

## Use it on a real page

1. Open the page in your browser, open DevTools, go to the Network tab, tick "Preserve log".
2. Type a fake, unique value in one field, for example `zebra.4242@example.com`. Click elsewhere or wait a few seconds. Do not press submit.
3. Right-click the request list, choose "Save all as HAR".
4. Run `snitchd page.har --canary "zebra.4242@example.com"`.

Options: `--ignore HOST` skips a host and its subdomains (repeatable), `--json` prints machine-readable output. The exit code is 1 when a third party got the text, 0 when none did, 2 when the file cannot be read, so it also works in a script.

A HAR file can contain cookies and tokens. Keep it to yourself and do not use your real data as the canary.

## How it works

```
 browser HAR  ──►  list of requests
                        │
 your canary  ──►  variants: plain, hex, base64, md5, sha1, sha256
                        │   (also lowercase and trimmed, as trackers do)
                        ▼
         each request: url, body, form params, headers
         + url-decoded and base64-decoded copies
                        │
                        ▼
      same site as first request? own : LEAK
```

The "same site" test keeps the last two labels of the host name (three for suffixes like `co.uk`). It is a short rule, not the full public suffix list.

## Limits

- It only finds text it can recognise. Encrypted, compressed or custom-encoded payloads are not seen.
- A HAR exported by a browser may omit request bodies for some requests (WebSocket frames, beacons in some versions). A clean result proves only that the exported file is clean.
- A third-party host can be a processor the site hired on purpose (a payment form, a spam filter). snitchd tells you where the text went, not whether that is allowed.
- The bundled example is synthetic.

## Develop

```
python -m venv .venv && .venv/bin/pip install -e . pytest && .venv/bin/python -m pytest
```

MIT license.
