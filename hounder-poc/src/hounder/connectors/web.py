"""Public web page connector: one configured URL -> one record with text, metadata and links.

It does not crawl. Following links, paginating or logging in are deliberately out of scope; add
them as separate, explicitly configured sources if a target's terms allow it.
"""

from collections.abc import Iterator

from hounder.config import redact_url
from hounder.connectors._html import extract_html, parse_iso_datetime
from hounder.connectors.base import Connector, register
from hounder.errors import ConnectorError
from hounder.models import CollectedItem, sha256_hex

HTML_TYPES = ("text/html", "application/xhtml+xml")
_PUBLISHED_KEYS = (
    "article:published_time",
    "og:published_time",
    "datepublished",
    "date",
    "dc.date",
)
_KEEP_META = (
    "description",
    "og:description",
    "og:type",
    "og:site_name",
    "og:url",
    "author",
    "article:author",
    "generator",
    "keywords",
    "twitter:site",
    "twitter:creator",
)


def parse_html_page(
    html: str,
    *,
    source_name: str,
    connector: str,
    page_url: str,
    retrieval_sha256: str,
    extra_metadata: dict[str, object] | None = None,
) -> CollectedItem:
    page = extract_html(html, base_url=page_url)
    published = next(
        (dt for key in _PUBLISHED_KEYS if (dt := parse_iso_datetime(page.meta.get(key)))), None
    )
    metadata: dict[str, object] = {
        "meta": {k: page.meta[k] for k in _KEEP_META if k in page.meta},
        "lang": page.lang,
        "canonical": page.canonical,
        "raw_links": page.links,
        "image_urls": page.images,
        "tags": [t.strip() for t in page.meta.get("keywords", "").split(",") if t.strip()],
        **(extra_metadata or {}),
    }
    return CollectedItem(
        source_name=source_name,
        connector=connector,
        source_url=page_url,
        content_text=page.text,
        item_url=page.canonical or page_url,
        title=page.title,
        author=page.meta.get("author") or page.meta.get("article:author") or None,
        published_at=published,
        metadata={k: v for k, v in metadata.items() if v not in (None, [], {}, "")},
        retrieval_sha256=retrieval_sha256,
    )


@register
class WebConnector(Connector):
    name = "web"
    description = "A single public web page (HTML): visible text, metadata, links, image references"

    def collect(self) -> Iterator[CollectedItem]:
        result = self.session.get_ok(
            self.source.url, headers={"Accept": "text/html,application/xhtml+xml;q=0.9"}
        )
        if result.content_type and result.content_type not in HTML_TYPES:
            raise ConnectorError(
                f"{redact_url(result.url)}: expected HTML, got {result.content_type!r} "
                "(use another connector)"
            )
        yield parse_html_page(
            result.text(),
            source_name=self.source.name,
            connector=self.name,
            page_url=result.url,
            retrieval_sha256=sha256_hex(result.content),
            extra_metadata={"http_status": result.status_code, "redirects": result.redirect_chain},
        )
