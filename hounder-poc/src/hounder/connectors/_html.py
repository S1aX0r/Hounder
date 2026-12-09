"""HTML -> text/links/images, shared by the feed, web and local connectors (pure, offline)."""

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin

from bs4 import BeautifulSoup, Tag

_DROP_TAGS = ("script", "style", "noscript", "template", "svg", "iframe", "object", "embed")
_BLOCK_TAGS = [
    "p",
    "div",
    "br",
    "li",
    "ul",
    "ol",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "tr",
    "td",
    "th",
    "table",
    "section",
    "article",
    "header",
    "footer",
    "aside",
    "nav",
    "blockquote",
    "pre",
    "hr",
    "dd",
    "dt",
    "figcaption",
    "main",
]
_SPACES = re.compile(r"[ \t\u00a0\u200b]+")  # spaces, tabs, NBSP, zero-width space


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out = []
    for v in values:
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return out


def safe_join(base: str, href: str) -> str:
    """urljoin that never raises: malformed/defanged hrefs (``hxxp://evil[.]test``) are kept
    verbatim - they are exactly what link analysis wants to see."""
    try:
        return urljoin(base, href)
    except ValueError:
        return href


@dataclass(slots=True)
class ExtractedHtml:
    text: str
    links: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    title: str | None = None
    meta: dict[str, str] = field(default_factory=dict)
    canonical: str | None = None
    lang: str | None = None


def _attr(tag: Tag, name: str) -> str:
    value = tag.get(name)
    if isinstance(value, list):
        return " ".join(value)
    return (value or "").strip()


def extract_html(html: str, base_url: str = "") -> ExtractedHtml:
    soup = BeautifulSoup(html, "html.parser")  # stdlib parser: no lxml/C deps, never fetches
    meta: dict[str, str] = {}
    for tag in soup.find_all("meta"):
        key = (_attr(tag, "property") or _attr(tag, "name") or _attr(tag, "itemprop")).lower()
        content = _attr(tag, "content")
        if key and content and key not in meta:
            meta[key] = content[:2000]
    canonical = None
    for tag in soup.find_all("link"):
        rel = [r.lower() for r in (tag.get("rel") or [])]
        if "canonical" in rel and _attr(tag, "href"):
            canonical = safe_join(base_url, _attr(tag, "href"))
            break
    title_tag = soup.find("title")
    title = meta.get("og:title") or (title_tag.get_text(strip=True) if title_tag else None)
    html_tag = soup.find("html")
    lang = _attr(html_tag, "lang") or None if isinstance(html_tag, Tag) else None

    links = [safe_join(base_url, _attr(a, "href")) for a in soup.find_all("a") if _attr(a, "href")]
    images = [safe_join(base_url, _attr(i, "src")) for i in soup.find_all("img") if _attr(i, "src")]

    for tag in soup.find_all(list(_DROP_TAGS)):
        tag.decompose()
    for tag in soup.find_all(_BLOCK_TAGS):  # keep inline text on one line, blocks on their own
        tag.insert_before("\n")
        tag.insert_after("\n")
    body = soup.find("body") or soup
    lines = [_SPACES.sub(" ", line).strip() for line in body.get_text().splitlines()]
    text = "\n".join(line for line in lines if line)
    return ExtractedHtml(
        text=text,
        links=_dedupe(links),
        images=_dedupe(images),
        title=title or None,
        meta=meta,
        canonical=canonical,
        lang=lang,
    )


def parse_iso_datetime(value: Any) -> datetime | None:
    """Best-effort ISO 8601 parsing; naive values are assumed to be UTC."""
    if not value or not isinstance(value, str):
        return None
    candidate = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
