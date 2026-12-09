from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from hounder.config import HounderConfig, NetworkConfig
from hounder.network import NetworkSession
from hounder.storage import Storage

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"

Handler = Callable[[httpx.Request], httpx.Response]


@pytest.fixture
def cfg(tmp_path: Path) -> HounderConfig:
    cfg = HounderConfig(network=NetworkConfig(request_delay_seconds=0))
    cfg.general.data_dir = tmp_path / "data"
    return cfg


@pytest.fixture
def storage(cfg: HounderConfig):
    with Storage(cfg.general.resolved_database_url()) as st:
        yield st


@pytest.fixture
def make_session(cfg: HounderConfig, storage: Storage):
    sessions: list[NetworkSession] = []

    def factory(handler: Handler, **net_overrides: object) -> NetworkSession:
        net = cfg.network.model_copy(update=net_overrides)
        session = NetworkSession(
            net, sink=storage.record_network_event, transport=httpx.MockTransport(handler)
        )
        sessions.append(session)
        return session

    yield factory
    for s in sessions:
        s.close()


def robots_allow_all(request: httpx.Request) -> httpx.Response | None:
    if request.url.path == "/robots.txt":
        return httpx.Response(404)
    return None
