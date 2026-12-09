"""``hounder network status|validate|test`` logic (the CLI only renders these results)."""

import importlib.util
import os
import ssl
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from hounder.config import HounderConfig, NetworkConfig, redact_url
from hounder.errors import NetworkError, NetworkPolicyError
from hounder.network.transport import NetworkSession

Level = Literal["ok", "info", "warn", "error"]
ENV_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE")


@dataclass(frozen=True, slots=True)
class Finding:
    level: Level
    check: str
    message: str


def dns_mode(cfg: NetworkConfig) -> str:
    scheme = urlsplit(cfg.proxy).scheme.lower() if cfg.proxy else ""
    if scheme in ("socks5", "socks5h"):
        return "proxy-side (hostnames are sent to the SOCKS5 proxy)"
    if scheme in ("http", "https"):
        return "proxy-side (CONNECT / absolute-URI requests carry the hostname)"
    return "local system resolver (direct connections)"


def network_status(cfg: NetworkConfig) -> list[tuple[str, str]]:
    if not cfg.verify_tls:
        tls = "DISABLED (certificates are not checked)"
    elif cfg.ca_bundle:
        tls = f"verified with custom CA bundle {cfg.ca_bundle}"
    else:
        tls = "verified (certifi CA bundle)"
    return [
        ("proxy", redact_url(cfg.proxy) or "none (direct connections)"),
        ("dns", dns_mode(cfg)),
        ("tls", tls),
        ("timeouts", f"connect {cfg.connect_timeout:g}s / read {cfg.read_timeout:g}s"),
        ("user agent", cfg.user_agent),
        ("max response", f"{cfg.max_response_bytes:,} bytes"),
        ("redirects", f"followed manually, max {cfg.max_redirects}, no HTTPS->HTTP downgrade"),
        ("politeness", f"{cfg.request_delay_seconds:g}s between requests per host"),
        ("robots.txt", "respected" if cfg.respect_robots_txt else "IGNORED"),
        ("private targets", "allowed" if cfg.allow_private_addresses else "refused"),
        ("environment", "HTTP(S)_PROXY / NO_PROXY / SSL_CERT_FILE / .netrc ignored"),
    ]


def validate_network(cfg: HounderConfig) -> list[Finding]:
    from hounder.connectors import get_connector  # local import: avoids a cycle at import time

    net = cfg.network
    out: list[Finding] = []
    scheme = urlsplit(net.proxy).scheme.lower() if net.proxy else ""

    if not net.proxy:
        out.append(
            Finding("info", "proxy", "no proxy: every source sees this host's public IP address")
        )
    else:
        out.append(Finding("ok", "proxy", f"{redact_url(net.proxy)} ({scheme})"))
        if scheme.startswith("socks") and importlib.util.find_spec("socksio") is None:
            out.append(Finding("error", "proxy", "SOCKS proxy needs `pip install httpx[socks]`"))
        if scheme == "socks5":
            out.append(
                Finding(
                    "info",
                    "dns",
                    "httpx already sends hostnames to the proxy for socks5://; prefer the "
                    "explicit socks5h:// so the URL keeps proxy-side DNS when reused with curl "
                    "and similar tools, where socks5:// resolves locally",
                )
            )
        if scheme == "http":
            out.append(
                Finding(
                    "info",
                    "proxy",
                    "plain-HTTP proxy: HTTPS is tunnelled via CONNECT, but the proxy hop itself "
                    "is unencrypted and sees every destination hostname",
                )
            )
    out.append(Finding("info", "dns", dns_mode(net)))

    if not net.verify_tls:
        out.append(Finding("error", "tls", "TLS verification disabled: traffic can be MITMed"))
    elif net.ca_bundle is not None:
        try:
            ssl.create_default_context(cafile=str(net.ca_bundle))
            out.append(Finding("ok", "tls", f"custom CA bundle loads: {net.ca_bundle}"))
        except (OSError, ssl.SSLError) as exc:
            out.append(Finding("error", "tls", f"CA bundle {net.ca_bundle} unusable: {exc}"))
    else:
        out.append(Finding("ok", "tls", "certificate verification on (certifi bundle)"))

    present = [v for v in ENV_PROXY_VARS if os.environ.get(v) or os.environ.get(v.lower())]
    if present:
        hint = (
            'e.g. proxy = "${HTTPS_PROXY}" or ca_bundle = "${SSL_CERT_FILE}" (needed behind '
            "TLS-inspecting corporate proxies)"
        )
        out.append(
            Finding(
                "info",
                "environment",
                f"{', '.join(present)} set but ignored (trust_env=False); opt in explicitly in "
                f"hounder.toml, {hint}",
            )
        )
    if not net.respect_robots_txt:
        out.append(Finding("warn", "robots", "robots.txt is ignored for web sources"))
    if net.allow_private_addresses:
        out.append(Finding("warn", "targets", "loopback/private targets are allowed"))

    for src in cfg.sources:
        if not src.enabled:
            continue
        try:
            connector_cls = get_connector(src.connector)
        except KeyError:
            out.append(Finding("error", "connector", f"{src.name}: unknown connector"))
            continue
        if not connector_cls.requires_network:
            out.append(Finding("ok", "connector", f"{src.name}: offline connector"))
        elif connector_cls.uses_network_layer:
            out.append(Finding("ok", "connector", f"{src.name}: routed through the network layer"))
        else:
            out.append(
                Finding(
                    "warn",
                    "connector",
                    f"{src.name}: {src.connector} manages its own transport; Hounder's proxy, "
                    "TLS and audit settings do not apply to it",
                )
            )

    out.append(
        Finding(
            "info",
            "scope",
            "the proxy covers HTTP(S) requests made by this Hounder process only - not other "
            "processes, UDP, browser subsystems or DNS lookups done by other tools",
        )
    )
    return out


@dataclass(frozen=True, slots=True)
class ProbeResult:
    ok: bool
    url: str
    message: str
    status_code: int | None = None
    elapsed_ms: float | None = None


def probe_connectivity(session: NetworkSession, url: str) -> ProbeResult:
    try:
        result = session.get(url, check_robots=False)
    except (NetworkError, NetworkPolicyError) as exc:
        return ProbeResult(False, redact_url(url), str(exc))
    via = redact_url(session.cfg.proxy) or "direct"
    hops = f", {len(result.redirect_chain)} redirect(s)" if result.redirect_chain else ""
    return ProbeResult(
        ok=result.status_code < 400,
        url=redact_url(result.url),
        message=f"HTTP {result.status_code} via {via}{hops}",
        status_code=result.status_code,
        elapsed_ms=round(result.elapsed_ms, 1),
    )
