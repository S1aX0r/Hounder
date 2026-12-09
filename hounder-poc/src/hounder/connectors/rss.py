"""RSS/Atom connector (also covers Reddit's public ``/r/<sub>/.rss`` feeds).

Two feedparser pitfalls are avoided on purpose:

* ``feedparser.parse("https://...")`` fetches the URL itself through urllib, bypassing Hounder's
  proxy, TLS policy and audit trail - so bytes are fetched via the session instead;
* ``feedparser.parse(b"...")`` first tries ``open(<bytes>)`` as a *local file path*, so a server
  that answers with ``/home/user/notes.xml`` would make it read a local file. Wrapping the payload
  in ``io.BytesIO`` forces the in-memory path.
"""

import io
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import feedparser

from hounder.config import redact_url
from hounder.connectors._html import _dedupe, extract_html
from hounder.connectors.base import Connector, register
from hounder.errors import ConnectorError
from hounder.models import CollectedItem, sha256_hex


def _to_datetime(value: Any) -> datetime | None:
    if isinstance(value, time.struct_time):
        return datetime(*value[:6], tzinfo=UTC)
    return None


def parse_feed(
    data: bytes,
    *,
    source_name: str,
    connector: str,
    feed_url: str,
    content_type: str = "application/xml",
) -> Iterator[CollectedItem]:
    parsed = feedparser.parse(
        io.BytesIO(data),
        response_headers={"content-location": feed_url, "content-type": content_type},
        # Feed HTML is never rendered: extract_html only reads text and hrefs, and every export
        # escapes output. Keeping it unsanitised preserves javascript:/data:/hxxp: hrefs that
        # matter for analysis (feedparser's sanitiser would silently drop them).
        sanitize_html=False,
        resolve_relative_uris=True,
    )
    if not parsed.entries:
        if parsed.get("bozo"):
            raise ConnectorError(
                f"{redact_url(feed_url)}: not a parseable feed ({parsed.get('bozo_exception')})"
            )
        return
    digest = sha256_hex(data)
    feed_title = parsed.feed.get("title")
    for entry in parsed.entries:
        bodies = [c.get("value", "") for c in entry.get("content", [])] or [
            entry.get("summary", "")
        ]
        link = entry.get("link") or None
        extracted = extract_html("\n".join(bodies), base_url=link or feed_url)
        entry_links = [lk.get("href", "") for lk in entry.get("links", [])]
        metadata = {
            "guid": entry.get("id") or None,
            "feed_title": feed_title,
            "tags": [t.get("term") for t in entry.get("tags", []) if t.get("term")],
            "raw_links": _dedupe(entry_links + extracted.links),
            "image_urls": extracted.images,
            "enclosures": [e.get("href") for e in entry.get("enclosures", []) if e.get("href")],
        }
        yield CollectedItem(
            source_name=source_name,
            connector=connector,
            source_url=feed_url,
            content_text=extracted.text,
            item_url=link,
            title=entry.get("title") or None,
            author=entry.get("author") or None,
            published_at=_to_datetime(entry.get("published_parsed") or entry.get("updated_parsed")),
            metadata={k: v for k, v in metadata.items() if v not in (None, [], "")},
            retrieval_sha256=digest,
        )


@register
class RssConnector(Connector):
    name = "rss"
    description = "RSS 0.9x/1.0/2.0 and Atom feeds, including Reddit's public .rss feeds"

    def collect(self) -> Iterator[CollectedItem]:
        result = self.session.get_ok(
            self.source.url,
            headers={"Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9"},
        )
        yield from parse_feed(
            result.content,
            source_name=self.source.name,
            connector=self.name,
            feed_url=result.url,
            content_type=result.headers.get("content-type", "application/xml"),
        )
