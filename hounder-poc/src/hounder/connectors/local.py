"""Offline import of a permitted local dataset (``hounder collect --input PATH``).

Supported inputs (a file, or a directory scanned recursively):

* ``.json`` (a list of objects, or ``{"items": [...]}``), ``.jsonl`` / ``.ndjson``, ``.csv`` -
  record fields: ``content`` or ``text`` (required), ``title``, ``url``, ``author``,
  ``published`` (ISO 8601), ``tags`` (list or comma-separated), ``id``/``guid``; anything else
  is kept under ``metadata.extra``;
* ``.xml`` / ``.rss`` / ``.atom`` - a saved feed;
* ``.html`` / ``.htm`` - a saved page;  ``.txt`` / ``.md`` - one plain-text record.
"""

import csv
import io
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from hounder.connectors._html import parse_iso_datetime
from hounder.connectors.base import Connector, register
from hounder.connectors.rss import parse_feed
from hounder.connectors.web import parse_html_page
from hounder.errors import ConnectorError
from hounder.models import CollectedItem, sha256_hex

FEED_SUFFIXES = {".xml", ".rss", ".atom"}
RECORD_SUFFIXES = {".json", ".jsonl", ".ndjson", ".csv"}
HTML_SUFFIXES = {".html", ".htm"}
TEXT_SUFFIXES = {".txt", ".md"}
SUPPORTED = FEED_SUFFIXES | RECORD_SUFFIXES | HTML_SUFFIXES | TEXT_SUFFIXES
_KNOWN_FIELDS = {"content", "text", "title", "url", "author", "published", "tags", "id", "guid"}


class LocalOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: Path
    max_file_bytes: int = Field(100_000_000, gt=0)


def _records(path: Path, data: bytes) -> Iterator[dict[str, Any]]:
    text = data.decode("utf-8-sig", errors="replace")
    suffix = path.suffix.lower()
    if suffix == ".csv":
        yield from csv.DictReader(io.StringIO(text))
    elif suffix == ".json":
        doc = json.loads(text)
        rows = doc.get("items", []) if isinstance(doc, dict) else doc
        if not isinstance(rows, list):
            raise ConnectorError(f"{path}: expected a list of records")
        yield from (r for r in rows if isinstance(r, dict))
    else:
        for lineno, line in enumerate(text.splitlines(), 1):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ConnectorError(f"{path}:{lineno}: invalid JSON line") from exc


@register
class LocalImportConnector(Connector):
    name = "local"
    description = "Offline import of local JSON/JSONL/CSV records, saved feeds, pages or text"
    requires_network = False
    Options = LocalOptions

    @property
    def opts(self) -> LocalOptions:
        assert isinstance(self.options, LocalOptions)
        return self.options

    @property
    def path(self) -> Path:
        return self.opts.path

    def validate_source(self) -> None:
        if not self.path.exists():
            raise ConnectorError(f"input not found: {self.path}")

    def collect(self) -> Iterator[CollectedItem]:
        if self.path.is_dir():
            # A dump may contain planted symlinks (notes.txt -> ~/.aws/credentials): only real
            # files that resolve inside the directory are imported.
            root = self.path.resolve()
            files = sorted(
                p
                for p in self.path.rglob("*")
                if p.suffix.lower() in SUPPORTED
                and not p.is_symlink()
                and p.is_file()
                and p.resolve().is_relative_to(root)
            )
            if not files:
                raise ConnectorError(
                    f"{self.path}: no supported files ({', '.join(sorted(SUPPORTED))})"
                )
        else:
            files = [self.path]  # an explicitly named file is the user's own choice
        for file in files:
            yield from self._collect_file(file)

    def _collect_file(self, path: Path) -> Iterator[CollectedItem]:
        suffix = path.suffix.lower()
        if suffix not in SUPPORTED:
            raise ConnectorError(f"{path}: unsupported input type {suffix or '<none>'}")
        size = path.stat().st_size
        if size > self.opts.max_file_bytes:
            raise ConnectorError(f"{path}: {size} bytes exceeds max_file_bytes")
        data = path.read_bytes()
        digest = sha256_hex(data)
        uri = path.resolve().as_uri()
        if suffix in FEED_SUFFIXES:
            yield from parse_feed(
                data, source_name=self.source.name, connector=self.name, feed_url=uri
            )
        elif suffix in HTML_SUFFIXES:
            yield parse_html_page(
                data.decode("utf-8", errors="replace"),
                source_name=self.source.name,
                connector=self.name,
                page_url=uri,
                retrieval_sha256=digest,
            )
        elif suffix in TEXT_SUFFIXES:
            yield self.item(
                source_url=uri,
                title=path.name,
                content_text=data.decode("utf-8", errors="replace"),
                retrieval_sha256=digest,
            )
        else:
            for record in _records(path, data):
                yield self._from_record(record, uri, digest)

    def _from_record(self, record: dict[str, Any], uri: str, digest: str) -> CollectedItem:
        content = record.get("content") or record.get("text")
        if not content:
            raise ConnectorError(f"{uri}: record without `content`/`text`: {list(record)[:6]}")
        tags = record.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        extra = {k: v for k, v in record.items() if k not in _KNOWN_FIELDS and v not in (None, "")}
        metadata: dict[str, Any] = {"guid": record.get("guid") or record.get("id"), "tags": tags}
        if extra:
            metadata["extra"] = extra
        return self.item(
            source_url=uri,
            item_url=record.get("url") or None,
            title=record.get("title") or None,
            author=record.get("author") or None,
            content_text=str(content),
            published_at=parse_iso_datetime(record.get("published")),
            retrieval_sha256=digest,
            metadata={k: v for k, v in metadata.items() if v not in (None, [], "")},
        )
