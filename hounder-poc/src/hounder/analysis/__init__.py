"""Strictly offline analysis.

Nothing in this package may import network code (``httpx``, ``socket``, ``urllib.request``,
``hounder.network``...). ``tests/test_offline_guarantee.py`` enforces that statically, and the CLI
also runs every ``analyze`` command inside :func:`hounder.offline.no_network`, which makes any
socket connect or DNS lookup in the process fail loudly.

Analysis never "checks" a destination by visiting it: decoding a QR code or extracting a link
must not reach out to the attacker's infrastructure (README: "All external destinations should
be inspected before being opened").
"""
