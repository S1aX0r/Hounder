"""Timeline, duplicate detection and metadata summaries over stored items (offline)."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

from hounder.analysis.links import normalize_url
from hounder.models import StoredItem, normalize_text

# --------------------------------------------------------------------------------------
# timeline


@dataclass(frozen=True, slots=True)
class TimelineEntry:
    when: datetime
    estimated: bool  # True = no publication date, collection time used instead
    item_id: int
    source_name: str
    title: str
    url: str | None


def build_timeline(items: list[StoredItem]) -> list[TimelineEntry]:
    entries = [
        TimelineEntry(
            when=item.published_at or item.collected_at,
            estimated=item.published_at is None,
            item_id=item.id,
            source_name=item.source_name,
            title=item.title or item.content_text[:80],
            url=item.item_url,
        )
        for item in items
    ]
    return sorted(entries, key=lambda e: (e.when, e.item_id))


def per_day(entries: list[TimelineEntry]) -> list[tuple[date, int]]:
    counts = Counter(e.when.date() for e in entries)
    return sorted(counts.items())


# --------------------------------------------------------------------------------------
# duplicates


@dataclass(slots=True)
class DuplicateGroup:
    reason: str  # identical_content | same_permalink | same_title
    key: str
    item_ids: list[int] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


def find_duplicates(items: list[StoredItem], *, min_chars: int = 40) -> list[DuplicateGroup]:
    """Cross-record duplicates. Exact re-collection of the same record is already folded into
    ``seen_count`` at storage time; this finds syndicated/copied content across records."""
    by_content: dict[str, list[StoredItem]] = defaultdict(list)
    by_url: dict[str, list[StoredItem]] = defaultdict(list)
    by_title: dict[str, list[StoredItem]] = defaultdict(list)
    for item in items:
        if len(normalize_text(item.content_text)) >= min_chars:
            by_content[item.content_sha256].append(item)
        if item.item_url:
            by_url[normalize_url(item.item_url)].append(item)
        title = normalize_text(item.title or "")
        if len(title.split()) >= 4:
            by_title[title].append(item)

    groups: list[DuplicateGroup] = []
    claimed: set[frozenset[int]] = set()
    for reason, index in (
        ("identical_content", by_content),
        ("same_permalink", by_url),
        ("same_title", by_title),
    ):
        for key, members in index.items():
            ids = frozenset(m.id for m in members)
            if len(ids) < 2 or ids in claimed:
                continue
            claimed.add(ids)
            groups.append(
                DuplicateGroup(
                    reason=reason,
                    key=key,
                    item_ids=sorted(ids),
                    sources=sorted({m.source_name for m in members}),
                )
            )
    return groups


# --------------------------------------------------------------------------------------
# metadata


def summarize_metadata(items: list[StoredItem], top: int = 10) -> dict[str, Any]:
    dated = [i.published_at for i in items if i.published_at is not None]
    tags: Counter[str] = Counter()
    authors: Counter[str] = Counter()
    langs: Counter[str] = Counter()
    generators: Counter[str] = Counter()
    for item in items:
        tags.update(str(t).casefold() for t in item.metadata.get("tags", []) if t)
        if item.author:
            authors[item.author] += 1
        if item.metadata.get("lang"):
            langs[str(item.metadata["lang"]).lower()] += 1
        generator = (item.metadata.get("meta") or {}).get("generator")
        if generator:
            generators[generator] += 1
    return {
        "items": len(items),
        "by_source": dict(Counter(i.source_name for i in items).most_common()),
        "by_connector": dict(Counter(i.connector for i in items).most_common()),
        "dated": len(dated),
        "undated": len(items) - len(dated),
        "earliest": min(dated).isoformat() if dated else None,
        "latest": max(dated).isoformat() if dated else None,
        "top_tags": tags.most_common(top),
        "top_authors": authors.most_common(top),
        "languages": langs.most_common(top),
        "generators": generators.most_common(top),
        "re_seen_items": sum(1 for i in items if i.seen_count > 1),
    }
