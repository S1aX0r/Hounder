"""Runtime enforcement of "analysis is offline": block sockets and DNS inside a ``with`` block.

Lives outside ``hounder.analysis`` because it has to import :mod:`socket` to disarm it.
This is a tripwire, not a sandbox: C extensions calling libc directly are not covered.
"""

import socket
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from hounder.errors import NetworkDisabledError

_PATCHED_SOCKET_METHODS = ("connect", "connect_ex", "sendto", "sendmsg")
_PATCHED_FUNCTIONS = (
    "create_connection",
    "getaddrinfo",
    "gethostbyname",
    "gethostbyname_ex",
    "gethostbyaddr",
)


def _blocked(*_args: Any, **_kwargs: Any) -> Any:
    raise NetworkDisabledError("network access is disabled during offline analysis")


@contextmanager
def no_network() -> Iterator[None]:
    saved_methods = {name: getattr(socket.socket, name) for name in _PATCHED_SOCKET_METHODS}
    saved_funcs = {name: getattr(socket, name) for name in _PATCHED_FUNCTIONS}
    try:
        for name in _PATCHED_SOCKET_METHODS:
            setattr(socket.socket, name, _blocked)
        for name in _PATCHED_FUNCTIONS:
            setattr(socket, name, _blocked)
        yield
    finally:
        for name, method in saved_methods.items():
            setattr(socket.socket, name, method)
        for name, func in saved_funcs.items():
            setattr(socket, name, func)
