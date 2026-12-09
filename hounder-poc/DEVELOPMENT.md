# Hounder PoC - developer notes

This is a working proof of concept for the Hounder README: the Phase 1 foundation (package
layout, CLI, configuration, logging, storage, Docker) plus one thin, real path through every
layer of the architecture diagram. It is meant to be built on, not shipped as-is.

Everything here can be dropped into the root of the Hounder repository; the existing
`README.md`, `LICENSE` and logo are untouched.

## Quickstart

Python 3.11 or newer is required (the image uses 3.15, the README's target).

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'                 # dev extra includes zxing-cpp, so QR works without libzbar
cp hounder.example.toml hounder.toml    # hounder.toml is git-ignored

# fully offline: import the bundled sample data, analyse it, export a report
hounder collect --input examples/
hounder analyze                         # links + entities + duplicates by default
hounder analyze --timeline --metadata
hounder export -f html -o exports/report.html

# network layer
hounder network status
hounder network validate
hounder network test                    # one audited GET to network.test_url
hounder collect -s cisa-advisories      # live: one public RSS feed
hounder network audit
```

On Debian/Ubuntu/Kali the README's planned QR backend works after `sudo apt install libzbar0`
and `pip install -e '.[qr]'`. `hounder analyze --qr path/to/images/` decodes QR codes in local
images and explains what each would do if scanned. `docs/sample-report.html` and
`docs/sample-report.md` show what the exports look like for the bundled (fictitious) sample data.

Docker: `cp hounder.example.toml hounder.toml` first (otherwise Docker creates a directory with
that name), then `docker compose build && docker compose run --rm hounder collect`. Secrets go in
a git-ignored `.env` file that compose passes through as environment variables.

## How the README maps onto the code

| README component | Module | State in this PoC |
|---|---|---|
| CLI Interface | `hounder/cli.py` | All proposed commands and global flags work |
| Configuration Manager | `hounder/config.py` | TOML + pydantic, `${ENV}` interpolation, rejects inline secrets |
| Source Connectors | `hounder/connectors/` | `rss`, `web`, `github`, `local`; plugin entry points |
| Content Extraction / Normalization | `connectors/_html.py`, `models.py` | text, links, images, meta tags, provenance hashes |
| Network Privacy Layer | `hounder/network/` | proxy (HTTP/SOCKS5), TLS policy, caps, robots.txt, audit |
| QR and Link Analysis | `analysis/qr.py`, `analysis/links.py` | static only, never fetches |
| Entity Correlation | `analysis/entities.py`, `analysis/corpus.py` | IOC extraction, duplicates, timeline, metadata |
| Local Intelligence Database | `hounder/storage.py` | SQLAlchemy Core; SQLite default, PostgreSQL via URL |
| Search and Reporting | `hounder/export.py`, `analyze --output` | JSON, CSV, Markdown, HTML with provenance |
| Docker and Ansible | `Dockerfile`, `docker-compose.yml` | Docker done; Ansible not started |

`hounder/service.py` holds the orchestration so the CLI stays a thin rendering layer and
everything is testable without a terminal.

## Design decisions worth keeping

**One choke point for traffic.** Connectors never create HTTP clients; they get a
`NetworkSession`. That is the only reason these apply everywhere: the proxy, TLS verification,
a 10 MB response cap enforced while decompressing (Hounder decodes gzip/deflate itself in
bounded steps and refuses stacked or unknown `Content-Encoding`, so compression bombs stop at
the cap), a total transfer deadline against slow-drip servers, the per-host politeness delay,
the no-HTTPS-to-HTTP-downgrade rule, refusal of loopback/private/link-local targets including
obfuscated spellings such as `127.1`, `2130706433` or `0x7f.1`, and the audit table.
`trust_env=False` means `HTTP(S)_PROXY`, `NO_PROXY`, `SSL_CERT_FILE` and `.netrc` cannot silently
change routing; opt in explicitly with `proxy = "${HTTPS_PROXY}"` or
`ca_bundle = "${SSL_CERT_FILE}"` (needed behind TLS-inspecting corporate proxies). Redirects are
followed by hand so every hop is checked and logged, and `Authorization`/`Cookie` headers are
dropped as soon as a redirect changes origin. robots.txt is fetched through the same session
(Python's `RobotFileParser.read()` would bypass the proxy) and follows RFC 9309: 4xx means
allow, 5xx or unreachable means disallow.

**Two library traps are avoided on purpose.** `feedparser.parse(url)` fetches by itself through
urllib, outside the proxy and audit trail, so the RSS connector fetches bytes first.
`feedparser.parse(b"...")` tries `open(<bytes>)` as a local *file path* before parsing, so a
server answering with `/home/user/notes.xml` makes it read a local file; wrapping the payload in
`io.BytesIO` closes that (there is a regression test).

**Analysis is offline, twice over.** Nothing in `hounder/analysis/` imports network code
(`tests/test_offline_guarantee.py` checks the AST), and the `analyze` command runs inside
`hounder.offline.no_network()`, which makes socket connects and DNS lookups raise. Database writes
happen outside that block, so the guard still works with PostgreSQL. Link analysis therefore
never expands shorteners or follows redirects: it reports embedded redirect targets it can see in
query strings and flags the rest. A future `hounder network resolve URL` should be an explicit,
audited network action rather than something analysis does quietly.

**Secrets never touch the config file.** Values can reference `${VAR}` / `${VAR:-default}`.
Loading fails if a URL contains a password or a token-like query parameter, or a secret-looking
key (`token`, `password`, `api_key`, `x-api-key`...) holds a literal value; a literal *default*
inside `${VAR:-...}` or literal text around a reference counts as inline too. Connector
credentials are configured by naming the environment variable
(`token_env = "HOUNDER_GITHUB_TOKEN"`). URLs lose userinfo and token-like query parameters
(`token`, `key`, `sig`, `session`, AWS/GCS signatures...) before they are logged, stored,
printed or exported, so a private feed URL supplied via `${PRIVATE_FEED_URL}` stays private.

**Collected content is hostile input.** Terminal output and both log handlers strip ESC/C1
control codes, bare carriage returns and bidi overrides (Rich does not); CSV cells are all
quoted (semicolon-locale Excel would otherwise split `x;=1+1` into a formula cell) and cells that
start like a formula get a `'` prefix; Markdown escapes HTML plus link and image syntax; the HTML
report has a CSP of `default-src 'none'`, no remote loads, and shows URLs, including those inside
excerpts, as defanged text. Local imports skip symlinks inside directories (a dump containing
`notes.txt -> ~/.aws/credentials` imports nothing) and cap file size. QR decoding only accepts
raster formats (a "png" that is really EPS would otherwise reach Ghostscript), treats Pillow's
decompression-bomb warning as an error, isolates failures per image, and redacts Wi-Fi
passwords, OTP seeds, authenticator exports and URL tokens before anything is stored.

**Provenance on every record.** Each item keeps connector, source name, source URL, collection
run, first/last seen timestamps, a seen counter and the SHA-256 of the raw bytes it was parsed
from. Re-collecting the same record bumps `seen_count` instead of overwriting first-seen data.
Every collection run is a row in `collection_runs` with its parameters and outcome.

**Privacy-conscious defaults.** The data directory is created 0700 and the database and log
files 0600. The default User-Agent is honest (`Hounder/<version> (+repo URL)`). Emails and
hashtags are entity kinds you can drop in `[analysis] entity_kinds` when your legal basis does not
cover them.

## Adding a connector

Subclass `Connector`, give it a `name`, and yield `CollectedItem`s from `collect()`, fetching
only through `self.session` and parsing bytes locally. A complete, tested example lives in
`examples/plugins/mastodon_tag.py` (public posts for one hashtag via the Mastodon API); its
core is:

```python
class MastodonTagConnector(Connector):
    name = "mastodon-tag"
    description = "Public posts for one hashtag on one Mastodon instance (read-only API)"

    def collect(self) -> Iterator[CollectedItem]:
        result = self.session.get_ok(self.source.url, check_robots=False)  # API, not crawling
        digest = sha256_hex(result.content)
        for post in json.loads(result.content):
            page = extract_html(post.get("content", ""), base_url=post.get("url") or "")
            yield self.item(source_url=result.url, item_url=post.get("url"),
                            content_text=page.text, retrieval_sha256=digest, ...)
```

Built-in connectors register with the `@register` decorator; external packages ship connectors
without touching this repo by declaring an entry point in the `hounder.connectors` group. A connector that cannot use the shared session (for example MTProto
for Telegram) must set `uses_network_layer = False`; `hounder network validate` then warns that
Hounder's proxy and audit settings do not cover it. Connectors are read-only by contract: no
joining, following, posting or logging in to a user account on the researcher's behalf.

## Tests and checks

```bash
pytest                    # no test touches the real network (httpx.MockTransport)
ruff check . && ruff format --check .
mypy
```

## Known limitations and next steps

Hostnames are never resolved by Hounder itself (that would leak DNS outside the proxy), so a
name that *resolves* to a private address, such as `127.0.0.1.nip.io`, is not caught by the
private-target rule. When no proxy is configured, a resolve-check-and-pin step would close that
gap. The registrable-domain logic is a heuristic subset of the Public Suffix List; bundle a PSL
snapshot (MPL-2.0) before relying on it. The bundled IANA TLD list
(`analysis/resources/tlds.txt`) is a dated snapshot; refresh it from
https://data.iana.org/TLD/tlds-alpha-by-domain.txt now and then. Entity extraction is regex
based and documents its false positives (git SHAs read as sha1, dash-less UUIDs as md5, TLDs that
double as file extensions need three labels). The schema is created with `create_all`; switch to
Alembic before the schema starts to change.

Remaining roadmap items, roughly in order: Telegram/XMPP/X connectors behind the same contract,
an explicit audited `network resolve` command for shorteners and redirect chains, a
`--redact-paths` export option (provenance of local imports contains `file://` paths, which can
reveal usernames or case names when a report is shared), encrypted research archives (the README
already plans `cryptography`), full-text search over items, Ansible provisioning, PDF reports,
and CI running the test suite on Debian, Ubuntu and Kali images.
