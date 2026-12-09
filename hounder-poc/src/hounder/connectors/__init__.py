"""Source connectors. Importing this package registers the built-in connectors.

Planned (see README roadmap), each behind the same :class:`Connector` contract:
telegram (official API, public channels the researcher is authorised to read, no auto-join),
xmpp (authorised servers/rooms), x (official API), mastodon/fediverse, paste sites.
"""

from hounder.connectors import github, local, rss, web  # noqa: F401  (registration side effects)
from hounder.connectors.base import (
    CollectionWindow,
    Connector,
    ConnectorContext,
    available_connectors,
    get_connector,
    register,
)

__all__ = [
    "CollectionWindow",
    "Connector",
    "ConnectorContext",
    "available_connectors",
    "get_connector",
    "register",
]
