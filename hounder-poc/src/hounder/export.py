"""Exports with provenance: JSON, CSV, Markdown and HTML.

Collected content is untrusted. Every format keeps the record's provenance block. HTML output is
escaped, ships a Content-Security-Policy that forbids every remote load, and renders URLs as
defanged text rather than links; Markdown escapes HTML and link/image syntax (so a viewer cannot
fetch a tracking pixel); CSV cells are protected against formula injection.
"""

import csv
import html
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from hounder import __version__
from hounder.analysis.links import defang
from hounder.config import redact_url
from hounder.models import SEVERITY_ORDER, utcnow
from hounder.storage import Storage
from hounder.textsafe import csv_cell, one_line, safe_text

FORMATS = ("json", "csv", "markdown", "html")
EXCERPT = 600


def build_bundle(
    storage: Storage,
    *,
    source_names: list[str] | None = None,
    since: Any = None,
    until: Any = None,
) -> dict[str, Any]:
    items = storage.get_items(source_names=source_names, since=since, until=until)
    ids = [i.id for i in items]
    links, entities = storage.links_for(ids), storage.entities_for(ids)
    records = []
    for item in items:
        records.append(
            {
                "id": item.id,
                "title": item.title,
                "url": item.item_url,
                "author": item.author,
                "published_at": item.published_at.isoformat() if item.published_at else None,
                "content_text": item.content_text,
                "tags": item.metadata.get("tags", []),
                "metadata": item.metadata,
                "provenance": item.provenance(),
                "links": [
                    {
                        "url": lk["url"],
                        "normalized_url": lk["normalized_url"],
                        "registered_domain": lk["registered_domain"],
                        "origin": lk["origin"],
                        "severity": lk["max_severity"],
                        "flags": lk["flags"],
                    }
                    for lk in links[item.id]
                ],
                "entities": [
                    {"kind": e["kind"], "value": e["value"], "defanged": e["defanged"]}
                    for e in entities[item.id]
                ],
            }
        )
    qr = [
        {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in row.items()}
        for row in storage.list_qr_findings()
    ]
    return {
        "hounder": {
            "version": __version__,
            "exported_at": utcnow().isoformat(),
            "database": redact_url(storage.url),
            "filters": {
                "sources": source_names or [],
                "since": since.isoformat() if since else None,
                "until": until.isoformat() if until else None,
            },
        },
        "items": records,
        "qr_findings": qr,
    }


# --------------------------------------------------------------------------------------
# JSON / CSV


def export_json(bundle: dict[str, Any], path: Path) -> list[Path]:
    path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False, default=str), "utf-8")
    return [path]


def _write_csv(path: Path, header: list[str], rows: list[list[Any]]) -> Path:
    # QUOTE_ALL: in ';'-separator locales (e.g. German Excel) an unquoted "x;=1+1" would be
    # split into a second cell that starts with a formula.
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, quoting=csv.QUOTE_ALL)
        writer.writerow(header)
        writer.writerows([[csv_cell(v) for v in row] for row in rows])
    return path


def export_csv(bundle: dict[str, Any], path: Path) -> list[Path]:
    """``out.csv`` (items) plus ``out.links.csv`` and ``out.entities.csv``."""
    items = bundle["items"]
    prov = ["connector", "source_name", "source_url", "collected_at", "run_id", "retrieval_sha256"]
    written = [
        _write_csv(
            path,
            ["id", "title", "url", "author", "published_at", "tags", "content_text", *prov],
            [
                [
                    i["id"],
                    i["title"],
                    i["url"],
                    i["author"],
                    i["published_at"],
                    ";".join(map(str, i["tags"])),
                    i["content_text"],
                    *(i["provenance"][p] for p in prov),
                ]
                for i in items
            ],
        )
    ]
    stem = path.with_suffix("")
    written.append(
        _write_csv(
            Path(f"{stem}.links.csv"),
            [
                "item_id",
                "url",
                "normalized_url",
                "registered_domain",
                "origin",
                "severity",
                "flags",
            ],
            [
                [
                    i["id"],
                    lk["url"],
                    lk["normalized_url"],
                    lk["registered_domain"],
                    lk["origin"],
                    lk["severity"],
                    ";".join(f["code"] for f in lk["flags"]),
                ]
                for i in items
                for lk in i["links"]
            ],
        )
    )
    written.append(
        _write_csv(
            Path(f"{stem}.entities.csv"),
            ["item_id", "kind", "value", "defanged"],
            [[i["id"], e["kind"], e["value"], e["defanged"]] for i in items for e in i["entities"]],
        )
    )
    return written


# --------------------------------------------------------------------------------------
# shared report digest

_MD_SPECIAL = re.compile(r"([\\`*_\[\]()!|~#])")  # inline syntax incl. links, images, tables


def md(text: object) -> str:
    escaped = html.escape(one_line(text), quote=False)
    return _MD_SPECIAL.sub(r"\\\1", escaped)


def _url(url: str | None, defang_urls: bool) -> str:
    if not url:
        return ""
    return defang(url) if defang_urls else url


_AUTOLINKABLE = re.compile(r"(?i)\b(?:(http)(s?)://|(www)\.)")


def _excerpt(text: str, defang_urls: bool) -> str:
    """First EXCERPT characters, with URL schemes/www. defanged so no viewer autolinks them."""
    excerpt = text[:EXCERPT]
    if not defang_urls:
        return excerpt
    return _AUTOLINKABLE.sub(lambda m: f"hxxp{m.group(2)}://" if m.group(1) else "www[.]", excerpt)


def _digest(bundle: dict[str, Any]) -> dict[str, Any]:
    items = bundle["items"]
    links = [(i, lk) for i in items for lk in i["links"]]
    flagged = sorted(
        (pair for pair in links if SEVERITY_ORDER[pair[1]["severity"]] >= SEVERITY_ORDER["medium"]),
        key=lambda pair: -SEVERITY_ORDER[pair[1]["severity"]],
    )
    entity_kinds = Counter(e["kind"] for i in items for e in i["entities"])
    return {
        "by_source": Counter(i["provenance"]["source_name"] for i in items).most_common(),
        "top_domains": Counter(
            lk["registered_domain"] for _, lk in links if lk["registered_domain"]
        ).most_common(15),
        "flagged": flagged[:100],
        "entity_kinds": sorted(entity_kinds.items()),
        "link_count": len(links),
    }


# --------------------------------------------------------------------------------------
# Markdown


def export_markdown(bundle: dict[str, Any], path: Path, *, defang_urls: bool = True) -> list[Path]:
    meta, items, d = bundle["hounder"], bundle["items"], _digest(bundle)
    out = [
        "# Hounder research export",
        "",
        f"Exported {md(meta['exported_at'])} by Hounder {md(meta['version'])} from "
        f"`{one_line(meta['database'])}`. {len(items)} records, {d['link_count']} links. "
        "Content below is untrusted third-party data; URLs are defanged.",
        "",
        "## Records per source",
        "",
        "| Source | Records |",
        "|---|---|",
        *[f"| {md(s)} | {n} |" for s, n in d["by_source"]],
        "",
        "## Most-linked registrable domains",
        "",
        "| Domain | Links |",
        "|---|---|",
        *[f"| {md(_url(dom, defang_urls))} | {n} |" for dom, n in d["top_domains"]],
        "",
        "## Flagged links (medium and above)",
        "",
        "| Severity | URL | Flags | Record |",
        "|---|---|---|---|",
        *[
            f"| {lk['severity']} | {md(_url(lk['url'], defang_urls))} | "
            f"{md(', '.join(f['code'] for f in lk['flags'] if f['severity'] != 'info'))} | {i['id']} |"
            for i, lk in d["flagged"]
        ],
        "",
        "## Entities by kind",
        "",
        *[f"- {md(kind)}: {n}" for kind, n in d["entity_kinds"]],
        "",
        "## Records",
        "",
    ]
    for i in items:
        p = i["provenance"]
        out += [
            f"### {i['id']}. {md(i['title'] or '(untitled)')}",
            "",
            f"- URL: {md(_url(i['url'], defang_urls))}",
            f"- Published: {md(i['published_at'] or 'unknown')}; collected {md(p['collected_at'])}",
            f"- Provenance: {md(p['connector'])} / {md(p['source_name'])} from "
            f"{md(_url(p['source_url'], defang_urls))}, run {p['run_id']}, "
            f"sha256 {md(p['retrieval_sha256'] or '-')}",
            "",
            "> " + md(_excerpt(i["content_text"], defang_urls)),
            "",
        ]
    if bundle["qr_findings"]:
        out += ["## QR findings", "", "| Risk | Type | Payload | File |", "|---|---|---|---|"]
        out += [
            f"| {q['risk']} | {md(q['payload_type'])} | {md(_url(q['payload'], defang_urls))} | "
            f"{md(Path(q['file_path']).name)} |"
            for q in bundle["qr_findings"]
        ]
    path.write_text("\n".join(out) + "\n", "utf-8")
    return [path]


# --------------------------------------------------------------------------------------
# HTML

_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
_CSS = """
:root { color-scheme: light; }
body { font: 14px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 70rem; color: #1d232b;
       background: #f7f8fa; padding: 0 1rem; }
h1 { font-size: 1.6rem; margin-bottom: .2rem; } h2 { margin-top: 2rem; font-size: 1.15rem; }
.note { color: #5a6472; } table { border-collapse: collapse; width: 100%; background: #fff; }
th, td { border: 1px solid #dde1e6; padding: .35rem .5rem; text-align: left; vertical-align: top; }
th { background: #eef1f4; } code, .url { font-family: ui-monospace, monospace; word-break: break-all; }
.sev-high { color: #a4161a; font-weight: 600; } .sev-medium { color: #b35c00; font-weight: 600; }
.sev-low { color: #6b6b00; } .card { background: #fff; border: 1px solid #dde1e6;
       border-radius: 6px; padding: .8rem 1rem; margin: .8rem 0; }
.excerpt { white-space: pre-wrap; color: #333; border-left: 3px solid #dde1e6; padding-left: .6rem; }
.prov { font-size: 12px; color: #5a6472; }
"""


def h(value: object) -> str:
    return html.escape(safe_text(value), quote=True)


def _table(headers: list[str], rows: list[list[str]]) -> str:
    head = "".join(f"<th>{h(c)}</th>" for c in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def export_html(bundle: dict[str, Any], path: Path, *, defang_urls: bool = True) -> list[Path]:
    meta, items, d = bundle["hounder"], bundle["items"], _digest(bundle)

    def url_cell(url: str | None) -> str:
        return f'<span class="url">{h(_url(url, defang_urls))}</span>'

    def sev(level: str) -> str:
        return f'<span class="sev-{h(level)}">{h(level)}</span>'

    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        f"<meta http-equiv='Content-Security-Policy' content=\"{_CSP}\">",
        "<meta name='referrer' content='no-referrer'><meta name='robots' content='noindex'>",
        "<title>Hounder research export</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>Hounder research export</h1>",
        f"<p class='note'>Exported {h(meta['exported_at'])} by Hounder {h(meta['version'])} from "
        f"<code>{h(meta['database'])}</code>: {len(items)} records, {d['link_count']} links. "
        "Content is untrusted third-party data. URLs are shown as text"
        f"{' and defanged' if defang_urls else ''}; nothing on this page loads remote resources.</p>",
        "<h2>Records per source</h2>",
        _table(["Source", "Records"], [[h(s), str(n)] for s, n in d["by_source"]]),
        "<h2>Most-linked registrable domains</h2>",
        _table(["Domain", "Links"], [[url_cell(dom), str(n)] for dom, n in d["top_domains"]]),
        "<h2>Flagged links (medium and above)</h2>",
        _table(
            ["Severity", "URL", "Why", "Record"],
            [
                [
                    sev(lk["severity"]),
                    url_cell(lk["url"]),
                    h("; ".join(f["message"] for f in lk["flags"] if f["severity"] != "info")),
                    f"<a href='#item-{i['id']}'>#{i['id']}</a>",
                ]
                for i, lk in d["flagged"]
            ],
        ),
        "<h2>Entities by kind</h2>",
        _table(["Kind", "Count"], [[h(k), str(n)] for k, n in d["entity_kinds"]]),
    ]
    if bundle["qr_findings"]:
        parts += [
            "<h2>QR findings</h2>",
            _table(
                ["Risk", "Type", "Payload", "Why", "File (sha256)"],
                [
                    [
                        sev(q["risk"]),
                        h(q["payload_type"]),
                        url_cell(q["payload"]),
                        h("; ".join(f["message"] for f in q["flags"])),
                        f"{h(Path(q['file_path']).name)}<br><code>{h(q['file_sha256'][:16])}...</code>",
                    ]
                    for q in bundle["qr_findings"]
                ],
            ),
        ]
    parts.append("<h2>Records</h2>")
    for i in items:
        p = i["provenance"]
        ents = ", ".join(f"{e['kind']}:{e['value']}" for e in i["entities"][:30])
        parts.append(
            f"<div class='card' id='item-{i['id']}'><strong>#{i['id']} {h(i['title'] or '(untitled)')}"
            f"</strong><div>{url_cell(i['url'])}</div>"
            f"<div class='prov'>published {h(i['published_at'] or 'unknown')} | collected "
            f"{h(p['collected_at'])} | {h(p['connector'])}/{h(p['source_name'])} from "
            f"{url_cell(p['source_url'])} | run {h(p['run_id'])} | sha256 "
            f"<code>{h((p['retrieval_sha256'] or '-')[:16])}</code></div>"
            f"<p class='excerpt'>{h(_excerpt(i['content_text'], defang_urls))}</p>"
            + (f"<div class='prov'>entities: {h(ents)}</div>" if ents else "")
            + "</div>"
        )
    parts.append("</body></html>")
    path.write_text("\n".join(parts), "utf-8")
    return [path]


def export(bundle: dict[str, Any], fmt: str, path: Path, *, defang_urls: bool = True) -> list[Path]:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        return export_json(bundle, path)
    if fmt == "csv":
        return export_csv(bundle, path)
    if fmt == "markdown":
        return export_markdown(bundle, path, defang_urls=defang_urls)
    if fmt == "html":
        return export_html(bundle, path, defang_urls=defang_urls)
    raise ValueError(f"unknown export format {fmt!r}; choose from {', '.join(FORMATS)}")
