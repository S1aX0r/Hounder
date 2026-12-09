"""Domain records shared by connectors, storage, analysis and export.

These are plain dataclasses on purpose: analysis code must stay importable without any
network or database machinery.
"""

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, get_args

EntityKind = Literal[
    "domain",
    "ipv4",
    "ipv6",
    "email",
    "md5",
    "sha1",
    "sha256",
    "sha512",
    "cve",
    "attack_technique",
    "hashtag",
]
ENTITY_KINDS: tuple[EntityKind, ...] = get_args(EntityKind)

Severity = Literal["info", "low", "medium", "high"]
SEVERITY_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3}


def utcnow() -> datetime:
    return datetime.now(UTC)


def as_utc(value: datetime | None) -> datetime | None:
    """SQLite drops tzinfo; everything Hounder stores is UTC, so re-attach it on the way out."""
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


_WS = re.compile(r"\s+")


def normalize_text(text: str) -> str:
    return _WS.sub(" ", text).strip().casefold()


@dataclass(slots=True)
class CollectedItem:
    """One record yielded by a connector. Provenance travels with the record."""

    source_name: str
    connector: str
    source_url: str  # what was fetched/read: feed URL, page URL, API URL, file:// URI
    content_text: str  # plain text, HTML already stripped
    item_url: str | None = None  # permalink of the record itself, if any
    title: str | None = None
    author: str | None = None  # public author/handle as published by the source
    published_at: datetime | None = None
    metadata: dict[str, Any] = field(default_factory=dict)  # tags, raw_links, image_urls...
    retrieval_sha256: str | None = None  # hash of the raw bytes this record was parsed from
    collected_at: datetime = field(default_factory=utcnow)

    def identity_key(self) -> str:
        """Stable per-source identity: GUID > permalink > content."""
        guid = self.metadata.get("guid")
        if guid:
            return f"guid:{guid}"
        if self.item_url:
            return f"url:{self.item_url}"
        return f"content:{normalize_text((self.title or '') + ' ' + self.content_text)}"

    def fingerprint(self) -> str:
        return sha256_hex(f"{self.source_name}|{self.identity_key()}")

    def content_sha256(self) -> str:
        return sha256_hex(normalize_text(self.content_text))


@dataclass(slots=True)
class StoredItem:
    id: int
    fingerprint: str
    content_sha256: str
    source_name: str
    connector: str
    source_url: str
    item_url: str | None
    title: str | None
    author: str | None
    content_text: str
    published_at: datetime | None
    collected_at: datetime
    last_seen_at: datetime
    seen_count: int
    run_id: int | None
    retrieval_sha256: str | None
    metadata: dict[str, Any]

    def provenance(self) -> dict[str, Any]:
        return {
            "connector": self.connector,
            "source_name": self.source_name,
            "source_url": self.source_url,
            "collected_at": self.collected_at.isoformat(),
            "last_seen_at": self.last_seen_at.isoformat(),
            "seen_count": self.seen_count,
            "run_id": self.run_id,
            "retrieval_sha256": self.retrieval_sha256,
        }


@dataclass(frozen=True, slots=True)
class Flag:
    code: str
    severity: Severity
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "severity": self.severity, "message": self.message}


def max_severity(flags: list[Flag] | tuple[Flag, ...]) -> Severity:
    if not flags:
        return "info"
    return max((f.severity for f in flags), key=SEVERITY_ORDER.__getitem__)


@dataclass(slots=True)
class NetworkEvent:
    """One audited network request (successful or not)."""

    connector: str
    method: str
    url: str  # credentials redacted
    outcome: Literal["ok", "http_error", "error", "refused"]
    status_code: int | None = None
    bytes_received: int = 0
    elapsed_ms: float | None = None
    proxy: str = ""  # credentials redacted; "" = direct
    tls_verify: bool = True
    error: str | None = None
    run_id: int | None = None
    ts: datetime = field(default_factory=utcnow)
