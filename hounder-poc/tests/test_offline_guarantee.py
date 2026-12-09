"""The analysis package must stay network-free: statically (imports) and at runtime."""

import ast
import socket
from pathlib import Path

import pytest

import hounder.analysis
from hounder.errors import NetworkDisabledError
from hounder.offline import no_network

FORBIDDEN = {
    "socket",
    "ssl",
    "http",
    "urllib.request",
    "urllib3",
    "httpx",
    "httpcore",
    "requests",
    "aiohttp",
    "websocket",
    "websockets",
    "ftplib",
    "smtplib",
    "telnetlib",
    "asyncio",
    "subprocess",
    "hounder.network",
    "hounder.service",
    "hounder.storage",
}


def imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
        elif isinstance(node, ast.Call) and getattr(node.func, "id", "") == "__import__":
            found.update(
                a.value
                for a in node.args
                if isinstance(a, ast.Constant) and isinstance(a.value, str)
            )
    return found


ANALYSIS_FILES = sorted(Path(hounder.analysis.__file__).parent.rglob("*.py"))


@pytest.mark.parametrize("path", ANALYSIS_FILES, ids=lambda p: p.name)
def test_analysis_modules_import_no_network_code(path):
    bad = {
        mod
        for mod in imported_modules(path)
        if any(mod == f or mod.startswith(f + ".") for f in FORBIDDEN)
    }
    assert not bad, f"{path.name} imports {sorted(bad)}"


def test_no_network_blocks_and_restores():
    original = socket.socket.connect
    with no_network():
        with pytest.raises(NetworkDisabledError):
            socket.create_connection(("example.com", 80), timeout=1)
        with pytest.raises(NetworkDisabledError):
            socket.getaddrinfo("example.com", 443)
        with pytest.raises(NetworkDisabledError), socket.socket() as s:
            s.connect(("192.0.2.1", 80))
    assert socket.socket.connect is original
