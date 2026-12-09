"""Indicator / entity extraction from collected text (offline, regex + validation).

Kinds: domain, ipv4, ipv6, email, md5, sha1, sha256, sha512, cve, attack_technique, hashtag.
Defanged indicators (``evil[.]com``, ``hxxp://``) are refanged first and marked ``defanged``.

Known trade-offs, documented rather than hidden:

* 40-hex git commit IDs are reported as sha1, dash-less UUIDs as md5;
* TLDs that double as file extensions (``.py``, ``.md``, ``.zip``, ``.sh``...) only count as
  domains with three or more labels, or when they appear as the host of a URL - otherwise
  ``setup.py`` would be a domain;
* emails and hashtags are personal-ish data: drop them from ``[analysis] entity_kinds`` when
  your legal basis does not cover them (data minimisation).
"""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from hounder.analysis.links import extract_urls, known_tlds, refang, to_ascii_host
from hounder.models import ENTITY_KINDS

FILE_EXTENSION_TLDS = frozenset(
    "py md sh pl rs so ps cc zip mov app ai pm ml in am sc st cat java info data pub docs "
    "mobi cab inc mo cr cl sv fish ax".split()
)

_IPV4 = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?![\w]|\.\d)"
)
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_DOMAIN = re.compile(
    r"(?<![\w@.\-%])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59}))"
    r"(?![\w-]|\.[a-z0-9])",
    re.IGNORECASE,
)
_EMAIL = re.compile(
    r"(?<![\w.+-])([A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63})(?![\w-])"
)
_HASHES = {
    "md5": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])"),
    "sha1": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])"),
    "sha256": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])"),
    "sha512": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{128}(?![0-9A-Fa-f])"),
}
_CVE = re.compile(r"\bCVE-(?:19|20)\d{2}-\d{4,7}\b", re.IGNORECASE)
_ATTACK = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_HASHTAG = re.compile(r"(?<![\w#&/])#([^\W\d]\w{1,99})")
# "versions 2.9.1.0 and prior" / "Firmware: 1.2.0.6, 1.4.0.12" are versions, not IP addresses:
# a version keyword followed only by version-list tokens right before the dotted quad.
# Atomic group + possessive quantifiers: no backtracking (a digit run cannot be re-split).
_VERSION_CONTEXT = re.compile(
    r"\b(?:versions?|ver|v|firmware|fw|releases?|released|build|patch(?:ed)?|updates?|fixed in)"
    r"\b[\s:=]*+(?>(?:v?\d++(?:\.\d++)*+[a-z]?|and|or|to|through|prior|before|earlier|later"
    r"|[(),&-])\s*+)*+$",
    re.IGNORECASE,
)


def _looks_like_version(text: str, start: int) -> bool:
    return bool(_VERSION_CONTEXT.search(text[max(0, start - 80) : start]))


@dataclass(frozen=True, slots=True)
class Entity:
    kind: str
    value: str
    defanged: bool = False


def _valid_domain(domain: str, *, from_url: bool = False) -> bool:
    labels = domain.lower().rstrip(".").split(".")
    tld = labels[-1]
    if len(labels) < 2 or tld not in known_tlds():
        return False
    return from_url or tld not in FILE_EXTENSION_TLDS or len(labels) >= 3


def _scan(text: str, kinds: set[str]) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    if "ipv4" in kinds:
        found.update(
            ("ipv4", m.group(0))
            for m in _IPV4.finditer(text)
            if not _looks_like_version(text, m.start())
        )
    if "ipv6" in kinds:
        for m in _IPV6.finditer(text):
            candidate = m.group(0)
            if candidate.count(":") < 2 or not re.search(r"[0-9A-Fa-f]", candidate):
                continue
            try:
                found.add(("ipv6", str(ipaddress.IPv6Address(candidate))))
            except ValueError:
                continue
    emails = {m.group(1).lower() for m in _EMAIL.finditer(text)}
    emails = {e for e in emails if _valid_domain(e.rsplit("@", 1)[1], from_url=True)}
    if "email" in kinds:
        found.update(("email", e) for e in emails)
    if "domain" in kinds:
        email_domains = {e.rsplit("@", 1)[1] for e in emails}
        decoded = unquote(text)  # also see hosts inside percent-encoded redirect parameters
        for source_text in {text, decoded}:
            for m in _DOMAIN.finditer(source_text):
                domain = to_ascii_host(m.group(1))
                if _valid_domain(domain) and domain not in email_domains:
                    found.add(("domain", domain))
            for url, was_defanged in extract_urls(source_text):
                if was_defanged:
                    continue  # picked up (and marked defanged) by the refanged pass
                try:
                    host = urlsplit(url).hostname or ""
                except ValueError:
                    continue
                host = to_ascii_host(host)
                if host and not _is_ip(host) and _valid_domain(host, from_url=True):
                    found.add(("domain", host))
    for kind, pattern in _HASHES.items():
        if kind in kinds:
            found.update((kind, m.group(0).lower()) for m in pattern.finditer(text))
    if "cve" in kinds:
        found.update(("cve", m.group(0).upper()) for m in _CVE.finditer(text))
    if "attack_technique" in kinds:
        found.update(("attack_technique", m.group(0)) for m in _ATTACK.finditer(text))
    if "hashtag" in kinds:
        found.update(("hashtag", "#" + m.group(1).casefold()) for m in _HASHTAG.finditer(text))
    return found


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def extract_entities(text: str, kinds: Iterable[str] = ENTITY_KINDS) -> list[Entity]:
    wanted = set(kinds)
    unknown = wanted - set(ENTITY_KINDS)
    if unknown:
        raise ValueError(f"unknown entity kinds: {sorted(unknown)}")
    plain = _scan(text, wanted)
    refanged_text = refang(text)
    refanged = _scan(refanged_text, wanted) if refanged_text != text else set()
    entities = [Entity(kind, value) for kind, value in plain]
    entities += [Entity(kind, value, defanged=True) for kind, value in refanged - plain]
    return sorted(entities, key=lambda e: (e.kind, e.value))
