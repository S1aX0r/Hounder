"""Local intelligence storage (SQLAlchemy Core).

SQLite by default; any SQLAlchemy URL works (``postgresql+psycopg://...`` with the ``postgres``
extra). The schema is created on first use. A long-lived deployment should switch to Alembic
migrations before the schema starts changing (see DEVELOPMENT.md).
"""

import os
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import TracebackType
from typing import Any

import sqlalchemy as sa

from hounder import __version__
from hounder.config import redact_url
from hounder.logsetup import secure_mkdir
from hounder.models import CollectedItem, NetworkEvent, StoredItem, as_utc, utcnow

metadata = sa.MetaData()
TS = sa.DateTime(timezone=True)

collection_runs = sa.Table(
    "collection_runs",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("run_uuid", sa.String(36), nullable=False, unique=True),
    sa.Column("source_name", sa.String(100), nullable=False),
    sa.Column("connector", sa.String(50), nullable=False),
    sa.Column("started_at", TS, nullable=False),
    sa.Column("finished_at", TS),
    sa.Column("status", sa.String(20), nullable=False),  # running | ok | error
    sa.Column("items_new", sa.Integer, nullable=False, default=0),
    sa.Column("items_seen", sa.Integer, nullable=False, default=0),
    sa.Column("error", sa.Text),
    sa.Column("parameters", sa.JSON),
    sa.Column("hounder_version", sa.String(40)),
)

items = sa.Table(
    "items",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("fingerprint", sa.String(64), nullable=False, unique=True),
    sa.Column("content_sha256", sa.String(64), nullable=False, index=True),
    sa.Column("source_name", sa.String(100), nullable=False, index=True),
    sa.Column("connector", sa.String(50), nullable=False),
    sa.Column("source_url", sa.Text, nullable=False),
    sa.Column("item_url", sa.Text),
    sa.Column("title", sa.Text),
    sa.Column("author", sa.Text),
    sa.Column("content_text", sa.Text, nullable=False),
    sa.Column("published_at", TS),
    sa.Column("collected_at", TS, nullable=False),
    sa.Column("last_seen_at", TS, nullable=False),
    sa.Column("seen_count", sa.Integer, nullable=False, default=1),
    sa.Column("run_id", sa.Integer, sa.ForeignKey("collection_runs.id", ondelete="SET NULL")),
    sa.Column("retrieval_sha256", sa.String(64)),
    sa.Column("meta", sa.JSON, nullable=False),
)

links = sa.Table(
    "links",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("item_id", sa.Integer, sa.ForeignKey("items.id", ondelete="CASCADE"), index=True),
    sa.Column("url", sa.Text, nullable=False),
    sa.Column("normalized_url", sa.Text, nullable=False, index=True),
    sa.Column("scheme", sa.String(32), nullable=False),
    sa.Column("host", sa.Text, nullable=False),
    sa.Column("registered_domain", sa.Text, nullable=False, index=True),
    sa.Column("origin", sa.String(20), nullable=False),  # text | href | embedded
    sa.Column("max_severity", sa.String(10), nullable=False),
    sa.Column("flags", sa.JSON, nullable=False),
    sa.Column("analyzed_at", TS, nullable=False),
)

entities = sa.Table(
    "entities",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("item_id", sa.Integer, sa.ForeignKey("items.id", ondelete="CASCADE"), index=True),
    sa.Column("kind", sa.String(30), nullable=False),
    sa.Column("value", sa.Text, nullable=False),
    sa.Column("defanged", sa.Boolean, nullable=False, default=False),
    sa.Column("analyzed_at", TS, nullable=False),
    sa.UniqueConstraint("item_id", "kind", "value", name="uq_entity_per_item"),
)

qr_findings = sa.Table(
    "qr_findings",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("file_path", sa.Text, nullable=False),
    sa.Column("file_sha256", sa.String(64), nullable=False, index=True),
    sa.Column("decoder", sa.String(20), nullable=False),
    sa.Column("payload", sa.Text, nullable=False),
    sa.Column("payload_type", sa.String(40), nullable=False),
    sa.Column("risk", sa.String(10), nullable=False),
    sa.Column("flags", sa.JSON, nullable=False),
    sa.Column("details", sa.JSON, nullable=False),
    sa.Column("analyzed_at", TS, nullable=False),
)

network_events = sa.Table(
    "network_events",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("ts", TS, nullable=False, index=True),
    sa.Column("run_id", sa.Integer, sa.ForeignKey("collection_runs.id", ondelete="SET NULL")),
    sa.Column("connector", sa.String(50), nullable=False),
    sa.Column("method", sa.String(10), nullable=False),
    sa.Column("url", sa.Text, nullable=False),
    sa.Column("outcome", sa.String(12), nullable=False),
    sa.Column("status_code", sa.Integer),
    sa.Column("bytes_received", sa.Integer, nullable=False, default=0),
    sa.Column("elapsed_ms", sa.Float),
    sa.Column("proxy", sa.Text, nullable=False, default=""),
    sa.Column("tls_verify", sa.Boolean, nullable=False),
    sa.Column("error", sa.Text),
)


@dataclass(slots=True)
class LinkRecord:
    url: str
    normalized_url: str
    scheme: str
    host: str
    registered_domain: str
    origin: str
    max_severity: str
    flags: list[dict[str, str]]


@dataclass(slots=True)
class EntityRecord:
    kind: str
    value: str
    defanged: bool = False


def _sqlite_pragmas(dbapi_conn: Any, _record: Any) -> None:
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA foreign_keys=ON")
    cur.execute("PRAGMA journal_mode=WAL")
    cur.close()


def _row_dict(row: sa.Row[Any]) -> dict[str, Any]:
    out = dict(row._mapping)
    for key, value in out.items():
        if isinstance(value, datetime):
            out[key] = as_utc(value)
    return out


class Storage:
    def __init__(self, url: str) -> None:
        self.url = url
        db_file: Path | None = None
        if url.startswith("sqlite:///") and not url.endswith(":memory:"):
            db_file = Path(url.removeprefix("sqlite:///"))
            secure_mkdir(db_file.parent)
        self.engine = sa.create_engine(url)
        if self.engine.dialect.name == "sqlite":
            sa.event.listen(self.engine, "connect", _sqlite_pragmas)
        metadata.create_all(self.engine)
        if db_file is not None and db_file.exists():
            os.chmod(db_file, 0o600)

    # -- lifecycle -------------------------------------------------------------------
    def close(self) -> None:
        self.engine.dispose()

    def __enter__(self) -> "Storage":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # -- collection runs -------------------------------------------------------------
    def start_run(self, source_name: str, connector: str, parameters: dict[str, Any]) -> int:
        with self.engine.begin() as conn:
            result = conn.execute(
                collection_runs.insert().values(
                    run_uuid=str(uuid.uuid4()),
                    source_name=source_name,
                    connector=connector,
                    started_at=utcnow(),
                    status="running",
                    items_new=0,
                    items_seen=0,
                    parameters=parameters,
                    hounder_version=__version__,
                )
            )
            primary_key = result.inserted_primary_key
            assert primary_key is not None
            return int(primary_key[0])

    def finish_run(
        self, run_id: int, *, status: str, items_new: int, items_seen: int, error: str | None
    ) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                collection_runs.update()
                .where(collection_runs.c.id == run_id)
                .values(
                    finished_at=utcnow(),
                    status=status,
                    items_new=items_new,
                    items_seen=items_seen,
                    error=error,
                )
            )

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        query = sa.select(collection_runs).order_by(collection_runs.c.id.desc()).limit(limit)
        with self.engine.connect() as conn:
            return [_row_dict(r) for r in conn.execute(query)]

    # -- items -----------------------------------------------------------------------
    def upsert_item(self, item: CollectedItem, run_id: int | None) -> bool:
        """Insert a new record; for a known fingerprint only bump last_seen/seen_count.

        Returns True when the record is new. First-seen provenance is never overwritten.
        """
        fingerprint = item.fingerprint()
        now = utcnow()
        with self.engine.begin() as conn:
            existing = conn.execute(
                sa.select(items.c.id).where(items.c.fingerprint == fingerprint)
            ).first()
            if existing is not None:
                conn.execute(
                    items.update()
                    .where(items.c.id == existing.id)
                    .values(last_seen_at=now, seen_count=items.c.seen_count + 1)
                )
                return False
            conn.execute(
                items.insert().values(
                    fingerprint=fingerprint,
                    content_sha256=item.content_sha256(),
                    source_name=item.source_name,
                    connector=item.connector,
                    # a private feed URL may carry user:pass or ?token=; never persist those
                    source_url=redact_url(item.source_url),
                    item_url=redact_url(item.item_url) or None,
                    title=item.title,
                    author=item.author,
                    content_text=item.content_text,
                    published_at=as_utc(item.published_at),
                    collected_at=as_utc(item.collected_at),
                    last_seen_at=now,
                    seen_count=1,
                    run_id=run_id,
                    retrieval_sha256=item.retrieval_sha256,
                    meta=item.metadata,
                )
            )
            return True

    def get_items(
        self,
        *,
        source_names: Iterable[str] | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[StoredItem]:
        when = sa.func.coalesce(items.c.published_at, items.c.collected_at)
        query = sa.select(items).order_by(items.c.id)
        names = list(source_names or [])
        if names:
            query = query.where(items.c.source_name.in_(names))
        if since is not None:
            query = query.where(when >= as_utc(since))
        if until is not None:
            query = query.where(when <= as_utc(until))
        with self.engine.connect() as conn:
            return [self._to_item(r) for r in conn.execute(query)]

    @staticmethod
    def _to_item(row: sa.Row[Any]) -> StoredItem:
        d = _row_dict(row)
        return StoredItem(
            id=d["id"],
            fingerprint=d["fingerprint"],
            content_sha256=d["content_sha256"],
            source_name=d["source_name"],
            connector=d["connector"],
            source_url=d["source_url"],
            item_url=d["item_url"],
            title=d["title"],
            author=d["author"],
            content_text=d["content_text"],
            published_at=d["published_at"],
            collected_at=d["collected_at"],
            last_seen_at=d["last_seen_at"],
            seen_count=d["seen_count"],
            run_id=d["run_id"],
            retrieval_sha256=d["retrieval_sha256"],
            metadata=d["meta"] or {},
        )

    # -- analysis results ------------------------------------------------------------
    def replace_links(self, item_id: int, records: list[LinkRecord]) -> None:
        now = utcnow()
        with self.engine.begin() as conn:
            conn.execute(links.delete().where(links.c.item_id == item_id))
            if records:
                conn.execute(
                    links.insert(),
                    [
                        {
                            "item_id": item_id,
                            "url": r.url,
                            "normalized_url": r.normalized_url,
                            "scheme": r.scheme,
                            "host": r.host,
                            "registered_domain": r.registered_domain,
                            "origin": r.origin,
                            "max_severity": r.max_severity,
                            "flags": r.flags,
                            "analyzed_at": now,
                        }
                        for r in records
                    ],
                )

    def replace_entities(self, item_id: int, records: list[EntityRecord]) -> None:
        now = utcnow()
        unique = {(r.kind, r.value): r for r in records}
        with self.engine.begin() as conn:
            conn.execute(entities.delete().where(entities.c.item_id == item_id))
            if unique:
                conn.execute(
                    entities.insert(),
                    [
                        {
                            "item_id": item_id,
                            "kind": r.kind,
                            "value": r.value,
                            "defanged": r.defanged,
                            "analyzed_at": now,
                        }
                        for r in unique.values()
                    ],
                )

    def _grouped(self, table: sa.Table, item_ids: Iterable[int]) -> dict[int, list[dict[str, Any]]]:
        ids = list(item_ids)
        out: dict[int, list[dict[str, Any]]] = {i: [] for i in ids}
        if not ids:
            return out
        query = sa.select(table).where(table.c.item_id.in_(ids)).order_by(table.c.id)
        with self.engine.connect() as conn:
            for row in conn.execute(query):
                d = _row_dict(row)
                out[d["item_id"]].append(d)
        return out

    def links_for(self, item_ids: Iterable[int]) -> dict[int, list[dict[str, Any]]]:
        return self._grouped(links, item_ids)

    def entities_for(self, item_ids: Iterable[int]) -> dict[int, list[dict[str, Any]]]:
        return self._grouped(entities, item_ids)

    def add_qr_findings(self, findings: list[dict[str, Any]]) -> None:
        if not findings:
            return
        now = utcnow()
        with self.engine.begin() as conn:
            conn.execute(qr_findings.insert(), [{**f, "analyzed_at": now} for f in findings])

    def list_qr_findings(self) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            query = sa.select(qr_findings).order_by(qr_findings.c.id)
            return [_row_dict(r) for r in conn.execute(query)]

    # -- network audit ---------------------------------------------------------------
    def record_network_event(self, event: NetworkEvent) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                network_events.insert().values(
                    ts=as_utc(event.ts),
                    run_id=event.run_id,
                    connector=event.connector,
                    method=event.method,
                    url=event.url,
                    outcome=event.outcome,
                    status_code=event.status_code,
                    bytes_received=event.bytes_received,
                    elapsed_ms=event.elapsed_ms,
                    proxy=event.proxy,
                    tls_verify=event.tls_verify,
                    error=event.error,
                )
            )

    def list_network_events(self, limit: int = 50) -> list[dict[str, Any]]:
        query = sa.select(network_events).order_by(network_events.c.id.desc()).limit(limit)
        with self.engine.connect() as conn:
            return [_row_dict(r) for r in conn.execute(query)]

    # -- summary ---------------------------------------------------------------------
    def stats(self) -> dict[str, int]:
        tables = {
            "items": items,
            "links": links,
            "entities": entities,
            "qr_findings": qr_findings,
            "collection_runs": collection_runs,
            "network_events": network_events,
        }
        with self.engine.connect() as conn:
            return {
                name: int(conn.execute(sa.select(sa.func.count()).select_from(t)).scalar_one())
                for name, t in tables.items()
            }
