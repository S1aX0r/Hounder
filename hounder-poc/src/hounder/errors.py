"""Exception hierarchy. The CLI turns these into clean one-line errors (exit code 2)."""


class HounderError(Exception):
    """Base class for expected, user-facing errors."""


class ConfigError(HounderError):
    """Invalid or unsafe configuration."""


class ConnectorError(HounderError):
    """A connector could not collect from its source."""


class NetworkPolicyError(HounderError):
    """A request was refused by Hounder's own network policy (size cap, robots.txt, scheme...)."""


class NetworkError(HounderError):
    """A request failed at the transport level (DNS, TLS, timeout, proxy...)."""


class NetworkDisabledError(HounderError):
    """Raised when code tries to open a socket inside an offline-only section."""
