"""Static link intelligence: extract, refang, normalise and flag URLs. Never fetches anything.

Redirect chains are only recorded when they are *visible in the data* (URLs embedded in query
parameters). Expanding a shortener or following a live redirect is a network action and belongs
in the audited network layer, behind an explicit command - not in analysis.
"""

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

import idna

from hounder.config import DEFAULT_SUSPICIOUS_TLDS, DEFAULT_URL_SHORTENERS
from hounder.models import Flag, Severity, max_severity

# --------------------------------------------------------------------------------------
# reference data


@cache
def known_tlds() -> frozenset[str]:
    """IANA root-zone snapshot (bundled) plus RFC 7686 ``onion``."""
    raw = resources.files("hounder.analysis").joinpath("resources/tlds.txt").read_text("utf-8")
    words = {w for line in raw.splitlines() if not line.startswith("#") for w in line.split()}
    return frozenset(words | {"onion"})


# Multi-label public suffixes and shared-hosting platforms (each subdomain = a different owner).
# A heuristic subset of the Public Suffix List; swap in a bundled PSL for production use.
MULTI_LABEL_SUFFIXES = frozenset(
    """
    co.uk org.uk ac.uk gov.uk ltd.uk plc.uk me.uk net.uk sch.uk nhs.uk com.au net.au org.au
    edu.au gov.au co.nz org.nz govt.nz co.jp ne.jp or.jp ac.jp go.jp com.br net.br org.br gov.br
    com.cn net.cn org.cn gov.cn edu.cn co.in net.in org.in gov.in ac.in co.za org.za gov.za
    com.mx org.mx gob.mx com.tr org.tr gov.tr com.ar com.co com.sg com.hk com.tw com.my com.ph
    com.pk com.ng com.eg com.sa co.kr or.kr co.il org.il ac.il co.id or.id go.id com.ua in.ua
    com.pl co.th in.th gv.at co.at or.at
    """.split()
)
SHARED_HOSTING_SUFFIXES = frozenset(
    """
    github.io gitlab.io pages.dev workers.dev vercel.app netlify.app herokuapp.com
    azurewebsites.net cloudfront.net blogspot.com appspot.com web.app firebaseapp.com
    s3.amazonaws.com r2.dev ngrok.io ngrok-free.app trycloudflare.com duckdns.org no-ip.org
    ddns.net glitch.me repl.co onrender.com fly.dev surge.sh weebly.com wixsite.com
    """.split()
)
TRACKING_PARAMS = frozenset(
    "fbclid gclid dclid gbraid wbraid msclkid mc_cid mc_eid igshid yclid _hsenc _hsmi "
    "mkt_tok oly_anon_id oly_enc_id vero_id".split()
)
EXECUTABLE_EXTENSIONS = frozenset(
    "exe scr pif bat cmd vbs vbe jse wsf wsh hta msi msix appx ps1 psm1 jar apk ipa dmg "
    "pkg iso img vhd vhdx lnk cpl dll reg chm one".split()
)  # no "com"/"js": too many paths legitimately end in a domain name or a script
DOCUMENT_EXTENSIONS = frozenset(
    "pdf doc docx xls xlsx ppt pptx txt jpg jpeg png gif zip rar".split()
)
IMPERSONATED_TLDS = frozenset({"com", "net", "org", "gov", "edu", "mil", "int"})
DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21}
WEB_SCHEMES = frozenset({"http", "https"})
HOST_SCHEMES = WEB_SCHEMES | {"ftp"}
DANGEROUS_SCHEMES: dict[str, Severity] = {
    "javascript": "high",
    "vbscript": "high",
    "data": "high",
    "file": "medium",
}


@dataclass(frozen=True, slots=True)
class LinkPolicy:
    suspicious_tlds: frozenset[str] = frozenset(DEFAULT_SUSPICIOUS_TLDS)
    shorteners: frozenset[str] = frozenset(DEFAULT_URL_SHORTENERS)

    @classmethod
    def from_lists(cls, suspicious_tlds: list[str], shorteners: list[str]) -> "LinkPolicy":
        return cls(
            frozenset(t.lower().lstrip(".") for t in suspicious_tlds),
            frozenset(s.lower() for s in shorteners),
        )


# --------------------------------------------------------------------------------------
# refang / defang

_REFANG_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bh(?:xx|\*\*|XX)p(s?)(?:\[:\]|:)//", re.IGNORECASE), r"http\1://"),
    (re.compile(r"\bfxp(?:\[:\]|:)//", re.IGNORECASE), "ftp://"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
    (re.compile(r"\[@\]|\[at\]|\(at\)|\{at\}", re.IGNORECASE), "@"),
]


def refang(text: str) -> str:
    """Undo common defanging (``hxxps://evil[.]com``) so indicators can be extracted."""
    for pattern, replacement in _REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text


def defang(url: str) -> str:
    """Make a URL non-clickable for reports: ``https://evil.com`` -> ``hxxps://evil[.]com``."""
    out = re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE)
    head, sep, rest = out.partition("://")
    if not sep:
        return out.replace(".", "[.]")
    host, slash, tail = rest.partition("/")
    return f"{head}{sep}{host.replace('.', '[.]')}{slash}{tail}"


# --------------------------------------------------------------------------------------
# extraction

MAX_URL_LENGTH = 4096  # longer runs are split; keeps trimming and parsing linear-ish
_URL_RE = re.compile(
    rf"""(?:\b(?:https?|ftp)://|\bwww\.)[^\s<>"'`]{{1,{MAX_URL_LENGTH}}}""",
    re.IGNORECASE,
)
_TRAILING = ".,;:!?'\"*"
_PAIRS = (("(", ")"), ("[", "]"), ("{", "}"))


def _trim(url: str) -> str:
    """Drop trailing punctuation and unbalanced closing brackets (``(see https://x/a)``)."""
    while True:
        trimmed = url.rstrip(_TRAILING)
        for opening, closing in _PAIRS:
            excess = trimmed.count(closing) - trimmed.count(opening)
            if excess > 0:
                body = trimmed.rstrip(closing)
                trimmed = body + closing * max(0, len(trimmed) - len(body) - excess)
        if trimmed == url:
            return url
        url = trimmed


def _has_host(url: str) -> bool:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return False
    return "." in host or ":" in host


def extract_urls(text: str) -> list[tuple[str, bool]]:
    """Return ``(url, was_defanged)`` pairs in order of first appearance, deduplicated."""
    plain = {_trim(m.group(0)) for m in _URL_RE.finditer(text)}
    seen: dict[str, bool] = {}
    for match in _URL_RE.finditer(refang(text)):
        url = _trim(match.group(0))
        if url.lower().startswith("www."):
            url = "http://" + url
        if url not in seen and _has_host(url):
            seen[url] = url not in plain and url.removeprefix("http://") not in plain
    return list(seen.items())


# --------------------------------------------------------------------------------------
# parsing helpers


def to_ascii_host(host: str) -> str:
    host = host.rstrip(".").lower()
    if not host or host.isascii():
        return host
    try:
        return idna.encode(host, uts46=True).decode("ascii")
    except idna.IDNAError:
        try:
            return host.encode("idna").decode("ascii")
        except UnicodeError:
            return host


def to_unicode_host(host: str) -> str:
    if "xn--" not in host:
        return host
    try:
        return idna.decode(host)
    except idna.IDNAError:
        return host


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def registered_domain(host: str) -> str:
    """eTLD+1 heuristic (see MULTI_LABEL_SUFFIXES)."""
    host = host.rstrip(".").lower()
    if _ip(host) is not None:
        return host
    labels = host.split(".")
    if len(labels) < 2:
        return host
    for size in (3, 2):
        suffix = ".".join(labels[-size:])
        if (suffix in MULTI_LABEL_SUFFIXES or suffix in SHARED_HOSTING_SUFFIXES) and len(
            labels
        ) > size:
            return ".".join(labels[-(size + 1) :])
    return ".".join(labels[-2:])


def normalize_url(url: str) -> str:
    """Canonical form used for deduplication: lower-case scheme/host, punycode host, default
    port dropped, tracking parameters removed, remaining query sorted, fragment dropped,
    userinfo dropped (it never changes the destination)."""
    try:
        parts = urlsplit(url.strip())
        hostname = parts.hostname or ""
        port = parts.port
    except ValueError:
        return url.strip()
    scheme = parts.scheme.lower()
    host = to_ascii_host(hostname)
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port in (None, DEFAULT_PORTS.get(scheme)) else f"{host}:{port}"
    query = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if not k.lower().startswith("utm_") and k.lower() not in TRACKING_PARAMS
    ]
    path = parts.path or ("/" if scheme in WEB_SCHEMES else "")
    return urlunsplit((scheme, netloc, path, urlencode(sorted(query)), ""))


def _scripts(label: str) -> set[str]:
    found = set()
    for ch in label:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            found.add(name.split(" ", 1)[0] if name else "UNKNOWN")
    return found


# --------------------------------------------------------------------------------------
# analysis


@dataclass(slots=True)
class LinkReport:
    url: str
    normalized_url: str
    scheme: str
    host: str
    registered_domain: str
    flags: list[Flag] = field(default_factory=list)
    embedded_urls: list[str] = field(default_factory=list)

    @property
    def max_severity(self) -> Severity:
        return max_severity(self.flags)


def analyze_url(url: str, policy: LinkPolicy | None = None) -> LinkReport:
    policy = policy or LinkPolicy()
    flags: list[Flag] = []

    def flag(code: str, severity: Severity, message: str) -> None:
        flags.append(Flag(code, severity, message))

    try:
        parts = urlsplit(url.strip())
        raw_host = parts.hostname or ""
        port = parts.port
        username, password = parts.username, parts.password
    except ValueError as exc:
        report = LinkReport(url, url.strip(), "", "", "")
        report.flags.append(Flag("unparseable", "medium", f"URL cannot be parsed: {exc}"))
        return report

    scheme = parts.scheme.lower()
    host = to_ascii_host(raw_host)
    report = LinkReport(url, normalize_url(url), scheme, host, registered_domain(host), flags)

    if scheme not in HOST_SCHEMES:
        severity: Severity = DANGEROUS_SCHEMES.get(scheme, "info")
        flag("non_web_scheme", severity, f"{scheme or 'no'} scheme - not a normal web link")
        return report
    if scheme == "http":
        flag("plain_http", "info", "unencrypted HTTP")
    if username is not None or password is not None:
        flag(
            "userinfo",
            "high",
            f"text before '@' is decoration; the real host is {host or '?'}",
        )
    if "%" in raw_host or (parts.netloc and "%" in parts.netloc.rpartition("@")[2]):
        flag("encoded_host", "high", "percent-encoding in the host part")

    ip = _ip(host)
    if ip is not None:
        if ip.is_global:
            flag("ip_host", "medium", "host is a raw IP address instead of a domain name")
        else:
            flag("internal_ip_host", "medium", f"host is a non-public address ({ip})")
    elif host:
        labels = host.split(".")
        tld = labels[-1]
        if tld == "onion":
            flag("tor_onion", "info", "Tor onion service (resolvable only through Tor)")
        elif tld not in known_tlds():
            flag("unknown_tld", "medium", f".{tld} is not an IANA top-level domain")
        if tld in policy.suspicious_tlds:
            flag("suspicious_tld", "low", f".{tld} is frequently abused")
        if any(lbl.startswith("xn--") for lbl in labels):
            unicode_host = to_unicode_host(host)
            mixed = [lbl for lbl in unicode_host.split(".") if len(_scripts(lbl)) > 1]
            if mixed:
                flag("mixed_script", "high", f"homograph risk: mixed scripts in {', '.join(mixed)}")
            else:
                flag("punycode", "medium", f"internationalised host, displays as {unicode_host}")
        reg = report.registered_domain
        sub_labels = labels[: len(labels) - len(reg.split("."))]
        for i, lbl in enumerate(sub_labels[1:], start=1):
            if lbl in IMPERSONATED_TLDS:
                lookalike = f"{sub_labels[i - 1]}.{lbl}"
                flag(
                    "domain_in_subdomain",
                    "medium",
                    f"'{lookalike}' appears in the subdomain; the registrable domain is {reg}",
                )
                break
        if len(sub_labels) >= 4:
            flag("many_subdomains", "low", f"{len(sub_labels)} subdomain levels")
        if host in policy.shorteners or reg in policy.shorteners:
            flag("shortener", "medium", "URL shortener hides the destination (not expanded)")
        if any(reg.endswith("." + s) for s in SHARED_HOSTING_SUFFIXES):
            flag("shared_hosting", "low", f"free/shared hosting tenant ({reg})")
    else:
        flag("no_host", "medium", "URL has no host")

    if port is not None and port != DEFAULT_PORTS.get(scheme):
        flag("non_standard_port", "low", f"explicit port {port}")
    if len(url) > 500:
        flag("long_url", "low", f"{len(url)} characters long")

    filename = unquote(parts.path.rsplit("/", 1)[-1]).lower()
    if "." in filename:
        pieces = filename.split(".")
        ext = pieces[-1]
        if ext in EXECUTABLE_EXTENSIONS:
            if len(pieces) >= 3 and pieces[-2] in DOCUMENT_EXTENSIONS:
                flag("double_extension", "high", f"disguised executable: {filename}")
            else:
                flag("executable_download", "medium", f"links directly to a .{ext} file")

    for key, value in parse_qsl(parts.query, keep_blank_values=False):
        candidate = unquote(value)
        if re.match(r"^(?:https?:)?//", candidate, re.IGNORECASE):
            report.embedded_urls.append(candidate if ":" in candidate[:6] else "https:" + candidate)
            flag("embedded_url", "medium", f"parameter '{key}' carries another URL (redirector)")
    return report
