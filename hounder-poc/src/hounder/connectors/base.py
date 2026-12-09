"""Connector framework.

A connector turns one configured source into :class:`CollectedItem` records. The contract:

* network access only through ``self.session`` (the audited :class:`NetworkSession`). A connector
  that needs a different transport (e.g. Telegram's MTProto) must set
  ``uses_network_layer = False`` so ``hounder network validate`` can warn about it;
* read-only collection: never join, follow, subscribe, post, log in to a user account, or
  otherwise act on the researcher's behalf;
* keep provenance: ``source_url`` plus ``retrieval_sha256`` of the raw bytes that were parsed.

Third-party connectors register through the ``hounder.connectors`` entry-point group.
"""

import logging
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from importlib.metadata import entry_points
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, ValidationError

from hounder.config import HounderConfig, SourceConfig
from hounder.errors import ConfigError
from hounder.models import CollectedItem
from hounder.network import NetworkSession

log = logging.getLogger(__name__)
ENTRY_POINT_GROUP = "hounder.connectors"


class NoOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")


@dataclass(slots=True)
class CollectionWindow:
    limit: int | None = None
    since: datetime | None = None
    until: datetime | None = None

    def accepts(self, item: CollectedItem) -> bool:
        """Undated records are kept: dropping them would silently lose data."""
        when = item.published_at
        if when is None:
            return True
        if self.since is not None and when < self.since:
            return False
        return not (self.until is not None and when > self.until)


@dataclass(slots=True)
class ConnectorContext:
    config: HounderConfig
    session: NetworkSession | None  # None when running offline-only connectors


class Connector(ABC):
    name: ClassVar[str]
    description: ClassVar[str] = ""
    requires_network: ClassVar[bool] = True
    uses_network_layer: ClassVar[bool] = True
    Options: ClassVar[type[BaseModel]] = NoOptions

    def __init__(self, source: SourceConfig, ctx: ConnectorContext) -> None:
        self.source = source
        self.ctx = ctx
        try:
            self.options = self.Options.model_validate(source.options)
        except ValidationError as exc:
            details = "; ".join(
                f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
            )
            raise ConfigError(f"source {source.name!r}: invalid options: {details}") from exc
        self.validate_source()

    def validate_source(self) -> None:
        if self.requires_network and not self.source.url:
            raise ConfigError(f"source {self.source.name!r}: `url` is required for {self.name}")

    @property
    def session(self) -> NetworkSession:
        if self.ctx.session is None:
            raise RuntimeError(f"connector {self.name} needs a network session")
        return self.ctx.session

    def item(self, **fields: Any) -> CollectedItem:
        """Build a CollectedItem pre-filled with this source's identity."""
        return CollectedItem(source_name=self.source.name, connector=self.name, **fields)

    @abstractmethod
    def collect(self) -> Iterator[CollectedItem]:
        """Yield records lazily; the runner applies limit/since/until and stops early."""


_REGISTRY: dict[str, type[Connector]] = {}
_PLUGINS_LOADED = False


def register(cls: type[Connector]) -> type[Connector]:
    if not getattr(cls, "name", None):
        raise TypeError(f"{cls.__name__} must define a `name`")
    if cls.name in _REGISTRY and _REGISTRY[cls.name] is not cls:
        raise TypeError(f"connector name {cls.name!r} is already registered")
    _REGISTRY[cls.name] = cls
    return cls


def _load_plugins() -> None:
    global _PLUGINS_LOADED
    if _PLUGINS_LOADED:
        return
    _PLUGINS_LOADED = True
    for ep in entry_points(group=ENTRY_POINT_GROUP):
        try:
            cls = ep.load()
        except Exception as exc:  # noqa: BLE001 - a broken plugin must not break the CLI
            log.warning("could not load connector plugin %s: %s", ep.name, exc)
            continue
        if isinstance(cls, type) and issubclass(cls, Connector):
            _REGISTRY.setdefault(ep.name, cls)
        else:
            log.warning("entry point %s is not a Connector subclass; ignored", ep.name)


def available_connectors() -> dict[str, type[Connector]]:
    _load_plugins()
    return dict(sorted(_REGISTRY.items()))


def get_connector(name: str) -> type[Connector]:
    connectors = available_connectors()
    if name not in connectors:
        raise KeyError(name)
    return connectors[name]
