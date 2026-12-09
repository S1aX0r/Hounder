"""Orchestration between config, connectors, storage, analysis and export.

The CLI only parses arguments and renders; everything testable lives here. Analysis is split
into a pure ``compute_analysis`` (run inside ``no_network()``) and ``persist_analysis`` so the
offline tripwire stays meaningful even when the database is PostgreSQL over TCP.
"""

import logging
import re
from collections import Counter
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from hounder.analysis.corpus import (
    DuplicateGroup,
    TimelineEntry,
    build_timeline,
    find_duplicates,
    per_day,
    summarize_metadata,
)
from hounder.analysis.entities import extract_entities
from hounder.analysis.links import LinkPolicy, analyze_url, extract_urls
from hounder.analysis.qr import QRImageResult, analyze_image, iter_images
from hounder.config import HounderConfig, SourceConfig, redact_url
from hounder.connectors import CollectionWindow, ConnectorContext, get_connector
from hounder.errors import ConfigError
from hounder.logsetup import audit_log
from hounder.models import SEVERITY_ORDER, Flag, StoredItem, utcnow
from hounder.network import NetworkSession
from hounder.storage import EntityRecord, LinkRecord, Storage

log = logging.getLogger(__name__)

# --------------------------------------------------------------------------------------
# collection


@dataclass(slots=True)
class RunSummary:
    source: str
    connector: str
    run_id: int
    status: str
    items_new: int = 0
    items_seen: int = 0
    error: str | None = None


def open_storage(cfg: HounderConfig) -> Storage:
    return Storage(cfg.general.resolved_database_url())


def open_session(cfg: HounderConfig, storage: Storage) -> NetworkSession:
    return NetworkSession(cfg.network, sink=storage.record_network_event)


def run_source(
    cfg: HounderConfig,
    storage: Storage,
    session: NetworkSession | None,
    source: SourceConfig,
    window: CollectionWindow,
) -> RunSummary:
    try:
        connector_cls = get_connector(source.connector)
    except KeyError:
        raise ConfigError(
            f"source {source.name!r}: unknown connector {source.connector!r}"
        ) from None
    limit = window.limit or source.limit
    params = {
        "url": redact_url(source.url),
        "limit": limit,
        "since": window.since.isoformat() if window.since else None,
        "until": window.until.isoformat() if window.until else None,
        "option_keys": sorted(source.options),  # values may be paths/env names; keys suffice
    }
    run_id = storage.start_run(source.name, connector_cls.name, params)
    summary = RunSummary(source.name, connector_cls.name, run_id, "ok")
    try:
        if connector_cls.requires_network and session is None:
            raise ConfigError(f"{source.name}: connector {connector_cls.name} needs the network")
        connector = connector_cls(source, ConnectorContext(cfg, session))
        attribution = session.attributed(connector_cls.name, run_id) if session else nullcontext()
        with attribution:
            for item in connector.collect():
                if not window.accepts(item):
                    continue
                summary.items_seen += 1
                if storage.upsert_item(item, run_id):
                    summary.items_new += 1
                if limit and summary.items_seen >= limit:
                    break
    except Exception as exc:  # one failing source must not stop the others
        summary.status, summary.error = "error", f"{type(exc).__name__}: {exc}"
        log.debug("collection failure for %s", source.name, exc_info=True)
    storage.finish_run(
        run_id,
        status=summary.status,
        items_new=summary.items_new,
        items_seen=summary.items_seen,
        error=summary.error,
    )
    audit_log().info(
        "collect source=%s connector=%s run=%s status=%s new=%s seen=%s%s",
        summary.source,
        summary.connector,
        run_id,
        summary.status,
        summary.items_new,
        summary.items_seen,
        f" error={summary.error}" if summary.error else "",
    )
    return summary


def collect_sources(
    cfg: HounderConfig,
    storage: Storage,
    session: NetworkSession,
    names: list[str] | None,
    window: CollectionWindow,
) -> list[RunSummary]:
    sources = [cfg.source(n) for n in names] if names else [s for s in cfg.sources if s.enabled]
    if not sources:
        raise ConfigError("no enabled sources: add [[sources]] to hounder.toml or use --input")
    return [run_source(cfg, storage, session, src, window) for src in sources]


def import_input(
    cfg: HounderConfig, storage: Storage, path: Path, window: CollectionWindow
) -> RunSummary:
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "-", path.stem).strip("-.") or "input"
    source = SourceConfig(
        name=f"local-{stem}"[:100], connector="local", options={"path": str(path.resolve())}
    )
    return run_source(cfg, storage, None, source, window)


# --------------------------------------------------------------------------------------
# analysis


@dataclass(slots=True)
class AnalysisOptions:
    links: bool = False
    entities: bool = False
    duplicates: bool = False
    timeline: bool = False
    metadata: bool = False
    qr_paths: list[Path] = field(default_factory=list)

    def any_selected(self) -> bool:
        return any(
            (self.links, self.entities, self.duplicates, self.timeline, self.metadata)
        ) or bool(self.qr_paths)


@dataclass(slots=True)
class AnalysisResult:
    generated_at: datetime
    item_count: int
    links_by_item: dict[int, list[LinkRecord]] = field(default_factory=dict)
    entities_by_item: dict[int, list[EntityRecord]] = field(default_factory=dict)
    duplicates: list[DuplicateGroup] | None = None
    timeline: list[TimelineEntry] | None = None
    metadata: dict[str, Any] | None = None
    qr: list[QRImageResult] | None = None
    ran: list[str] = field(default_factory=list)


def _link_records(item: StoredItem, policy: LinkPolicy) -> list[LinkRecord]:
    candidates: list[tuple[str, str, bool]] = [
        (url, "text", defanged)
        for url, defanged in extract_urls(f"{item.title or ''}\n{item.content_text}")
    ]
    candidates += [
        (u, "href", False) for u in item.metadata.get("raw_links", []) if isinstance(u, str)
    ]
    candidates += [
        (u, "image", False) for u in item.metadata.get("image_urls", []) if isinstance(u, str)
    ]
    records: list[LinkRecord] = []
    seen: set[str] = set()
    queue = list(candidates)
    while queue:
        url, origin, defanged = queue.pop(0)
        if url in seen or len(seen) > 2000:
            continue
        seen.add(url)
        report = analyze_url(url, policy)
        flags = list(report.flags)
        if defanged:
            flags.append(Flag("defanged_in_source", "info", "written defanged in the source"))
        records.append(
            LinkRecord(
                url=url,
                normalized_url=report.normalized_url,
                scheme=report.scheme,
                host=report.host,
                registered_domain=report.registered_domain,
                origin=origin,
                max_severity=report.max_severity,
                flags=[f.as_dict() for f in flags],
            )
        )
        queue.extend((embedded, "embedded", False) for embedded in report.embedded_urls)
    return records


def compute_analysis(
    items: list[StoredItem], options: AnalysisOptions, cfg: HounderConfig
) -> AnalysisResult:
    """Pure function of its inputs: safe to run inside ``no_network()``."""
    policy = LinkPolicy.from_lists(cfg.analysis.suspicious_tlds, cfg.analysis.url_shorteners)
    result = AnalysisResult(generated_at=utcnow(), item_count=len(items))
    if options.links:
        result.ran.append("links")
        result.links_by_item = {item.id: _link_records(item, policy) for item in items}
    if options.entities:
        result.ran.append("entities")
        for item in items:
            found = extract_entities(
                f"{item.title or ''}\n{item.content_text}", cfg.analysis.entity_kinds
            )
            result.entities_by_item[item.id] = [
                EntityRecord(e.kind, e.value, e.defanged) for e in found
            ]
    if options.duplicates:
        result.ran.append("duplicates")
        result.duplicates = find_duplicates(items)
    if options.timeline:
        result.ran.append("timeline")
        result.timeline = build_timeline(items)
    if options.metadata:
        result.ran.append("metadata")
        result.metadata = summarize_metadata(items)
    if options.qr_paths:
        result.ran.append("qr")
        result.qr = [analyze_image(p, policy) for p in iter_images(options.qr_paths)]
    return result


def persist_analysis(storage: Storage, result: AnalysisResult) -> None:
    for item_id, link_records in result.links_by_item.items():
        storage.replace_links(item_id, link_records)
    for item_id, entity_records in result.entities_by_item.items():
        storage.replace_entities(item_id, entity_records)
    if result.qr:
        storage.add_qr_findings(
            [
                {
                    "file_path": str(r.path),
                    "file_sha256": r.sha256,
                    "decoder": decode.decoder,
                    "payload": assessment.redacted_payload,
                    "payload_type": assessment.payload_type,
                    "risk": assessment.risk,
                    "flags": [f.as_dict() for f in assessment.flags],
                    "details": assessment.details,
                }
                for r in result.qr
                for decode, assessment in r.findings
            ]
        )


def summarize_analysis(result: AnalysisResult, top: int = 15) -> dict[str, Any]:
    """JSON-friendly digest used by the console renderer and ``analyze --output``."""
    out: dict[str, Any] = {
        "generated_at": result.generated_at.isoformat(),
        "items_analyzed": result.item_count,
        "analyses": result.ran,
    }
    if "links" in result.ran:
        records = [r for rs in result.links_by_item.values() for r in rs]
        flagged = [
            {
                "item_id": item_id,
                "url": r.url,
                "severity": r.max_severity,
                "flags": [f["code"] for f in r.flags if f["severity"] != "info"],
            }
            for item_id, rs in result.links_by_item.items()
            for r in rs
            if SEVERITY_ORDER[r.max_severity] >= SEVERITY_ORDER["medium"]
        ]
        flagged.sort(key=lambda f: -SEVERITY_ORDER[str(f["severity"])])
        out["links"] = {
            "total": len(records),
            "unique_destinations": len({r.normalized_url for r in records}),
            "unique_registered_domains": len({r.registered_domain for r in records if r.host}),
            "by_severity": dict(Counter(r.max_severity for r in records)),
            "by_origin": dict(Counter(r.origin for r in records)),
            "top_domains": Counter(r.registered_domain for r in records if r.host).most_common(top),
            "flagged": flagged[:200],
        }
    if "entities" in result.ran:
        records_e = [e for es in result.entities_by_item.values() for e in es]
        by_kind: dict[str, Counter[str]] = {}
        for e in records_e:
            by_kind.setdefault(e.kind, Counter())[e.value] += 1
        out["entities"] = {
            "total": len(records_e),
            "defanged": sum(1 for e in records_e if e.defanged),
            "by_kind": {k: sum(c.values()) for k, c in sorted(by_kind.items())},
            "top_values": {k: c.most_common(10) for k, c in sorted(by_kind.items())},
        }
    if result.duplicates is not None:
        out["duplicates"] = [
            {"reason": g.reason, "item_ids": g.item_ids, "sources": g.sources}
            for g in result.duplicates
        ]
    if result.timeline is not None:
        out["timeline"] = {
            "per_day": [(d.isoformat(), n) for d, n in per_day(result.timeline)],
            "entries": [
                {
                    "when": e.when.isoformat(),
                    "estimated": e.estimated,
                    "item_id": e.item_id,
                    "source": e.source_name,
                    "title": e.title,
                    "url": e.url,
                }
                for e in result.timeline
            ],
        }
    if result.metadata is not None:
        out["metadata"] = result.metadata
    if result.qr is not None:
        out["qr"] = [
            {
                "file": str(r.path),
                "sha256": r.sha256,
                "error": r.error,
                "codes": [
                    {
                        "decoder": d.decoder,
                        "type": a.payload_type,
                        "risk": a.risk,
                        "payload": a.redacted_payload,
                        "flags": [f.as_dict() for f in a.flags],
                        "details": a.details,
                    }
                    for d, a in r.findings
                ],
            }
            for r in result.qr
        ]
    return out
