"""Neutralise attacker-controlled text before it reaches a terminal, spreadsheet or browser.

Rich does not strip ESC/C1 sequences, so a feed title could otherwise inject terminal escape
codes (colours, cursor moves, OSC 8 hyperlinks) or use a bare carriage return to overwrite a
line. Bidi overrides (Trojan-Source style) can make ``evil.com/moc.lapyap`` display as something
else. All of these are replaced with U+FFFD so tampering stays visible.
"""

import re

_UNSAFE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_REPLACEMENT = "\ufffd"
_ELLIPSIS = "\u2026"
# ASCII and full-width variants of characters spreadsheets treat as formula starters
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\uff1d", "\uff0b", "\uff0d", "\uff20")


def safe_text(value: object) -> str:
    text = "" if value is None else str(value)
    return _UNSAFE.sub(_REPLACEMENT, text.replace("\r\n", "\n"))


def one_line(value: object, max_len: int | None = None) -> str:
    text = " ".join(safe_text(value).split())
    if max_len is not None and len(text) > max_len:
        return text[: max_len - 1] + _ELLIPSIS
    return text


def csv_cell(value: object) -> object:
    """OWASP CSV-injection guard: text a spreadsheet would run as a formula gets a ' prefix."""
    if isinstance(value, str):
        if value.startswith(_FORMULA_PREFIXES):
            value = "'" + value
        return safe_text(value)
    return value
