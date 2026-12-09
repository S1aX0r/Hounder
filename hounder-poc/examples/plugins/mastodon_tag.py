"""Example third-party connector: public posts for one hashtag on one Mastodon instance.

Not registered by default. Ship it in its own package with an entry point::

    [project.entry-points."hounder.connectors"]
    mastodon-tag = "mastodon_tag:MastodonTagConnector"

and configure a source such as::

    [[sources]]
    name = "infosec-osint-tag"
    connector = "mastodon-tag"
    url = "https://infosec.exchange/api/v1/timelines/tag/osint?limit=40"
"""

import json
from collections.abc import Iterator

from hounder.connectors._html import extract_html, parse_iso_datetime
from hounder.connectors.base import Connector
from hounder.errors import ConnectorError
from hounder.models import CollectedItem, sha256_hex


class MastodonTagConnector(Connector):
    name = "mastodon-tag"
    description = "Public posts for one hashtag on one Mastodon instance (read-only API)"

    def collect(self) -> Iterator[CollectedItem]:
        # API access is governed by the instance's API terms and rate limits, not robots.txt.
        result = self.session.get_ok(self.source.url, check_robots=False)
        try:
            posts = json.loads(result.content)  # parse locally; never hand URLs to other libs
        except json.JSONDecodeError as exc:
            raise ConnectorError(f"{result.url}: not JSON") from exc
        digest = sha256_hex(result.content)
        for post in posts:
            page = extract_html(post.get("content", ""), base_url=post.get("url") or "")
            yield self.item(
                source_url=result.url,
                item_url=post.get("url"),
                author=(post.get("account") or {}).get("acct"),
                content_text=page.text,
                published_at=parse_iso_datetime(post.get("created_at")),
                retrieval_sha256=digest,
                metadata={
                    "guid": post.get("uri"),
                    "raw_links": page.links,
                    "tags": [t.get("name") for t in post.get("tags", []) if t.get("name")],
                },
            )
