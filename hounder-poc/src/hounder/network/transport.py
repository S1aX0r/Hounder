"""The single choke point for outbound traffic.

Every connector receives a :class:`NetworkSession`; nothing else in Hounder opens sockets. That
is what makes the proxy, TLS policy, size cap, deadlines, politeness delay, robots.txt handling
and the audit trail apply uniformly. Rules of thumb for connector authors:

* never pass a URL to a library that would fetch it itself (``feedparser.parse(url)``,
  ``RobotFileParser.read()``, ``PIL.Image.open(urlopen(...))``) - fetch bytes here, parse locally;
* never create your own ``httpx.Client``/``requests.Session``.
"""

import ipaddress
import logging
import re
import socket
import ssl
import time
import zlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any, Literal, NoReturn
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import httpx

from hounder.config import NetworkConfig, redact_text, redact_url
from hounder.errors import NetworkError, NetworkPolicyError
from hounder.logsetup import audit_log
from hounder.models import NetworkEvent

log = logging.getLogger(__name__)

ALLOWED_SCHEMES = frozenset({"http", "https"})
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
# never forwarded to a different origin when following a redirect by hand
CREDENTIAL_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
_NUMERIC_HOST = re.compile(r"^[0-9a-fx.]+$", re.IGNORECASE)
_VALID_HOST = re.compile(r"[a-z0-9_.-]+|\[?[0-9a-f:.]+\]?", re.IGNORECASE)  # after IDNA encoding
EventSink = Callable[[NetworkEvent], None]


@dataclass(slots=True)
class FetchResult:
    url: str  # final URL after redirects
    status_code: int
    headers: httpx.Headers
    content: bytes
    elapsed_ms: float
    redirect_chain: list[str] = field(default_factory=list)  # earlier hops, redacted

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    def text(self) -> str:
        charset = "utf-8"
        for part in self.headers.get("content-type", "").split(";")[1:]:
            key, _, value = part.strip().partition("=")
            if key.lower() == "charset" and value:
                charset = value.strip("\"'")
        try:
            return self.content.decode(charset, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")


def build_ssl_context(cfg: NetworkConfig) -> ssl.SSLContext | bool:
    if not cfg.verify_tls:
        return False
    if cfg.ca_bundle is not None:
        return ssl.create_default_context(cafile=str(cfg.ca_bundle))
    return True  # httpx default: certifi bundle


def classify_host(host: str) -> Literal["name", "public_ip", "private", "obfuscated_ip"]:
    """Classify a URL host *without* resolving it (a DNS lookup here would bypass the proxy).

    ``127.1``, ``2130706433``, ``0x7f.1`` and ``169.254.43518`` are not valid for
    :mod:`ipaddress` but the OS resolver still turns them into addresses, so any all-numeric
    host that is not a canonical dotted quad is treated as an obfuscated IP literal.
    """
    host = host.strip("[]").rstrip(".").lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost"):
        return "private"
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        if _NUMERIC_HOST.fullmatch(host) and any(c.isdigit() for c in host):
            try:
                socket.inet_aton(host)
            except OSError:
                return "name"  # e.g. "deadbeef.cafe" style hex-looking names
            return "obfuscated_ip"
        return "name"
    return "public_ip" if addr.is_global else "private"


class _BoundedDecoder:
    """Content-decoding that can never inflate past the cap (gzip/deflate bombs)."""

    def __init__(self, encoding: str | None, cap: int) -> None:
        self.cap = cap
        self.total = 0
        self.encoding = encoding
        self._raw_deflate = False
        if encoding in ("gzip", "x-gzip"):
            self._obj: Any = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            self._obj = zlib.decompressobj()
        else:
            self._obj = None

    def _count(self, data: bytes) -> bytes:
        self.total += len(data)
        if self.total > self.cap:
            raise NetworkPolicyError(f"response exceeds cap of {self.cap} B")
        return data

    def feed(self, data: bytes) -> bytes:
        if self._obj is None:
            return self._count(data)
        out: list[bytes] = []
        buf = data
        while buf:
            try:
                piece = self._obj.decompress(buf, self.cap - self.total + 1)
            except zlib.error:
                if self.encoding == "deflate" and not self._raw_deflate and self.total == 0:
                    self._raw_deflate = True  # some servers send raw deflate without a header
                    self._obj = zlib.decompressobj(-zlib.MAX_WBITS)
                    continue
                raise NetworkPolicyError("corrupt compressed response") from None
            out.append(self._count(piece))
            buf = self._obj.unconsumed_tail
        return b"".join(out)

    def flush(self) -> bytes:
        return self._count(self._obj.flush()) if self._obj is not None else b""


class NetworkSession:
    """Audited, policy-enforcing wrapper around one ``httpx.Client``."""

    def __init__(
        self,
        cfg: NetworkConfig,
        *,
        sink: EventSink | None = None,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.cfg = cfg
        self.connector = "hounder"
        self.run_id: int | None = None
        self._sink = sink
        self._clock = clock
        self._sleep = sleep
        self._last_hit: dict[str, float] = {}
        self._robots: dict[str, RobotFileParser] = {}
        self._client = httpx.Client(
            proxy=cfg.proxy or None,
            verify=build_ssl_context(cfg),
            timeout=httpx.Timeout(cfg.read_timeout, connect=cfg.connect_timeout),
            follow_redirects=False,  # followed manually so every hop is policy-checked + audited
            # only codings _BoundedDecoder can cap; never br/zstd even if their libs are installed
            headers={"User-Agent": cfg.user_agent, "Accept-Encoding": "gzip, deflate"},
            trust_env=False,  # HTTP(S)_PROXY, NO_PROXY, SSL_CERT_FILE and .netrc are ignored
            transport=transport,
        )

    # -- lifecycle -------------------------------------------------------------------
    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "NetworkSession":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    @contextmanager
    def attributed(self, connector: str, run_id: int | None) -> Iterator["NetworkSession"]:
        """Attribute audit events to a connector/run for the duration of the block."""
        previous = (self.connector, self.run_id)
        self.connector, self.run_id = connector, run_id
        try:
            yield self
        finally:
            self.connector, self.run_id = previous

    # -- public API ------------------------------------------------------------------
    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        check_robots: bool = True,
    ) -> FetchResult:
        chain: list[str] = []
        current = url
        hop_headers = dict(headers or {})
        for _ in range(self.cfg.max_redirects + 1):
            self._check_target(current, previous=chain[-1] if chain else None)
            if check_robots and self.cfg.respect_robots_txt:
                self._check_robots(current)
            status, resp_headers, content, elapsed = self._request("GET", current, hop_headers)
            location = resp_headers.get("location")
            if status in REDIRECT_CODES and location:
                chain.append(current)
                try:
                    current = urljoin(current, location)
                except ValueError:
                    self._refuse(location, "malformed redirect Location header")
                if _origin(current) != _origin(chain[-1]):
                    hop_headers = {
                        k: v for k, v in hop_headers.items() if k.lower() not in CREDENTIAL_HEADERS
                    }
                continue
            return FetchResult(
                url=current,
                status_code=status,
                headers=resp_headers,
                content=content,
                elapsed_ms=elapsed,
                redirect_chain=[redact_url(u) for u in chain],
            )
        raise NetworkPolicyError(
            f"more than {self.cfg.max_redirects} redirects starting at {redact_url(url)}"
        )

    def get_ok(self, url: str, **kwargs: Any) -> FetchResult:
        result = self.get(url, **kwargs)
        if result.status_code >= 400:
            raise NetworkError(f"GET {redact_url(result.url)} returned HTTP {result.status_code}")
        return result

    # -- policy ----------------------------------------------------------------------
    def _check_target(self, url: str, previous: str | None) -> None:
        try:
            parts = urlsplit(url)
            hostname = parts.hostname
            # same parser the transport will use; rejects bad ports, IPv4 typos, controls
            raw_host = httpx.URL(url).raw_host.decode("ascii", "replace")
        except (ValueError, httpx.InvalidURL):
            self._refuse(url, "malformed URL")
        scheme = parts.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            self._refuse(url, f"scheme {scheme or '<none>'!r} is not allowed")
        if not hostname:
            self._refuse(url, "URL has no host")
        if not _VALID_HOST.fullmatch(raw_host):
            self._refuse(url, "invalid characters in host")
        if previous is not None and urlsplit(previous).scheme == "https" and scheme == "http":
            self._refuse(url, "redirect would downgrade HTTPS to plain HTTP")
        kind = classify_host(hostname or "")
        if kind == "obfuscated_ip":
            self._refuse(url, "non-canonical IP literal in host")
        if kind == "private" and not self.cfg.allow_private_addresses:
            self._refuse(url, "target is a loopback/private/link-local address")

    def _refuse(self, url: str, reason: str) -> NoReturn:
        self._emit(NetworkEvent(self.connector, "GET", redact_url(url), "refused", error=reason))
        raise NetworkPolicyError(f"refused {redact_url(url)}: {reason}")

    def _check_robots(self, url: str) -> None:
        parts = urlsplit(url)
        base = f"{parts.scheme}://{parts.netloc}"
        parser = self._robots.get(base)
        if parser is None:
            parser = self._load_robots(base)
            self._robots[base] = parser
        agent = self.cfg.user_agent.split("/", 1)[0] or "*"
        if not parser.can_fetch(agent, url):
            self._refuse(url, "disallowed by robots.txt")

    def _load_robots(self, base: str) -> RobotFileParser:
        """RFC 9309: 4xx -> allow all; 5xx or unreachable -> disallow all."""
        parser = RobotFileParser()
        disallow_all = ["User-agent: *", "Disallow: /"]
        try:
            result = self.get(f"{base}/robots.txt", check_robots=False)
        except (NetworkError, NetworkPolicyError) as exc:
            log.warning(
                "robots.txt for %s unreachable (%s); treating site as disallowed",
                redact_url(base),
                exc,
            )
            parser.parse(disallow_all)
            return parser
        if result.status_code >= 500:
            parser.parse(disallow_all)
        elif result.status_code >= 400:
            parser.parse([])  # no rules = everything allowed
        else:
            parser.parse(result.text().splitlines())
        return parser

    def _politeness_delay(self, url: str) -> None:
        host = (urlsplit(url).hostname or "").lower()
        last = self._last_hit.get(host)
        if last is not None:
            wait = self.cfg.request_delay_seconds - (self._clock() - last)
            if wait > 0:
                self._sleep(wait)
        self._last_hit[host] = self._clock()

    # -- transport -------------------------------------------------------------------
    def _request(
        self, method: str, url: str, headers: dict[str, str] | None
    ) -> tuple[int, httpx.Headers, bytes, float]:
        self._politeness_delay(url)
        cap = self.cfg.max_response_bytes
        safe_url = redact_url(url)
        started = time.perf_counter()
        deadline = self._clock() + self.cfg.total_timeout
        decoder: _BoundedDecoder | None = None
        try:
            with self._client.stream(method, url, headers=headers) as resp:
                declared = resp.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > cap:
                    raise NetworkPolicyError(f"declared size {declared} B exceeds cap {cap} B")
                codings = [
                    c.strip().lower()
                    for c in resp.headers.get("content-encoding", "").split(",")
                    if c.strip() and c.strip().lower() != "identity"
                ]
                if len(codings) > 1 or (
                    codings and codings[0] not in ("gzip", "x-gzip", "deflate")
                ):
                    raise NetworkPolicyError(f"unsupported content-encoding {codings}")
                chunks: list[bytes] = []
                if resp.is_stream_consumed:
                    # pre-loaded by an in-memory transport (tests, caches): already decoded
                    decoder = _BoundedDecoder(None, cap)
                    chunks.append(decoder.feed(resp.content))
                else:
                    decoder = _BoundedDecoder(codings[0] if codings else None, cap)
                    for raw in resp.iter_raw():
                        chunks.append(decoder.feed(raw))
                        if self._clock() > deadline:
                            raise NetworkPolicyError(
                                f"transfer exceeded total_timeout ({self.cfg.total_timeout:g}s)"
                            )
                    chunks.append(decoder.flush())
                elapsed = (time.perf_counter() - started) * 1000
                outcome: Literal["ok", "http_error"] = (
                    "ok" if resp.status_code < 400 else "http_error"
                )
                self._emit(
                    NetworkEvent(
                        self.connector,
                        method,
                        safe_url,
                        outcome,
                        status_code=resp.status_code,
                        bytes_received=decoder.total,
                        elapsed_ms=round(elapsed, 1),
                    )
                )
                return resp.status_code, resp.headers, b"".join(chunks), elapsed
        except NetworkPolicyError as exc:
            received = decoder.total if decoder else 0
            self._emit(
                NetworkEvent(
                    self.connector,
                    method,
                    safe_url,
                    "refused",
                    bytes_received=received,
                    error=str(exc),
                )
            )
            raise NetworkPolicyError(f"refused {safe_url}: {exc}") from exc
        except httpx.InvalidURL as exc:
            self._emit(NetworkEvent(self.connector, method, safe_url, "refused", error=str(exc)))
            raise NetworkPolicyError(f"refused {safe_url}: invalid URL") from exc
        except httpx.HTTPError as exc:
            detail = redact_text(f"{type(exc).__name__}: {exc}")
            self._emit(NetworkEvent(self.connector, method, safe_url, "error", error=detail))
            raise NetworkError(f"{method} {safe_url} failed: {detail}") from exc

    def _emit(self, event: NetworkEvent) -> None:
        event.run_id = self.run_id
        event.proxy = redact_url(self.cfg.proxy)
        event.tls_verify = self.cfg.verify_tls
        audit_log().info(
            "net %s %s %s status=%s bytes=%s ms=%s%s",
            event.connector,
            event.method,
            event.url,
            event.status_code if event.status_code is not None else event.outcome,
            event.bytes_received,
            event.elapsed_ms,
            f" error={event.error}" if event.error else "",
        )
        if self._sink is not None:
            self._sink(event)


def _origin(url: str) -> tuple[str, str, int | None]:
    try:
        parts = urlsplit(url)
        return parts.scheme.lower(), (parts.hostname or "").lower(), parts.port
    except ValueError:
        return ("", url, None)
