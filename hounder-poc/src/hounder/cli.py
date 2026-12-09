"""Hounder command-line interface (Typer + Rich).

The command set mirrors the README's proposed interface: ``collect``, ``analyze``,
``network status|validate|test|audit`` and ``export``, plus ``sources`` for a quick overview.
Everything printed from collected data goes through :mod:`hounder.textsafe` first.
"""

import functools
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, time
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, ParamSpec, TypeVar

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from hounder import __version__, service
from hounder.config import HounderConfig, load_config, redact_url
from hounder.connectors import CollectionWindow, available_connectors
from hounder.errors import HounderError
from hounder.export import build_bundle, export
from hounder.logsetup import setup_logging
from hounder.network.checks import network_status, probe_connectivity, validate_network
from hounder.offline import no_network
from hounder.textsafe import one_line, safe_text

app = typer.Typer(
    name="hounder",
    help="Hounder - modular, privacy-conscious OSINT collection and analysis (PoC).",
    no_args_is_help=True,
    add_completion=False,
)
network_app = typer.Typer(
    help="Network privacy layer: status, validation, connectivity test, audit log.",
    no_args_is_help=True,
)
app.add_typer(network_app, name="network")

P = ParamSpec("P")
R = TypeVar("R")
LEVEL_STYLE = {"ok": "green", "info": "cyan", "warn": "yellow", "error": "bold red"}
SEV_STYLE = {"info": "dim", "low": "yellow", "medium": "dark_orange", "high": "bold red"}


class ExportFormat(StrEnum):
    json = "json"
    csv = "csv"
    markdown = "markdown"
    html = "html"


class ReportFormat(StrEnum):
    json = "json"
    markdown = "markdown"


@dataclass(slots=True)
class State:
    cfg: HounderConfig
    out: Console


def handle_errors(func: Callable[P, R]) -> Callable[P, R]:
    """Expected failures become one clean message on stderr and exit code 2."""

    @functools.wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return func(*args, **kwargs)
        except HounderError as exc:
            Console(stderr=True, highlight=False).print(
                Text(f"error: {safe_text(exc)}", style="bold red"), soft_wrap=True
            )
            raise typer.Exit(2) from exc

    return wrapper


def _state(ctx: typer.Context) -> State:
    state = ctx.obj
    assert isinstance(state, State)
    return state


def parse_when(value: str | None, *, end_of_day: bool = False) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise typer.BadParameter(f"{value!r} is not an ISO date or date-time") from None
    if len(value.strip()) == 10 and end_of_day:  # plain date: include the whole day
        parsed = datetime.combine(parsed.date(), time.max)
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _table(title: str, *columns: str) -> Table:
    table = Table(title=title, title_justify="left", show_lines=False, expand=False)
    for col in columns:
        table.add_column(col, overflow="fold")
    return table


def _cell(value: Any, max_len: int | None = 100) -> Text:
    return Text(one_line("" if value is None else value, max_len))


def _version(value: bool) -> None:
    if value:
        typer.echo(f"hounder {__version__}")
        raise typer.Exit()


# --------------------------------------------------------------------------------------
# root


@app.callback()
@handle_errors
def root(
    ctx: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config", "-c", help="Config file (default: $HOUNDER_CONFIG, ./hounder.toml)"
        ),
    ] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Warnings and errors only")] = False,
    log_file: Annotated[
        Path | None, typer.Option("--log-file", help="Also log (incl. audit) to this file")
    ] = None,
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version, is_eager=True, help="Show version and exit"),
    ] = False,
) -> None:
    cfg = load_config(config)
    setup_logging(
        cfg.general.log_level, log_file or cfg.general.log_file, verbose=verbose, quiet=quiet
    )
    # soft_wrap: one-line messages (paths, URLs) are never broken mid-word; tables still fit.
    # --quiet mutes logs, not results.
    ctx.obj = State(cfg=cfg, out=Console(highlight=False, soft_wrap=True))


# --------------------------------------------------------------------------------------
# sources


@app.command()
@handle_errors
def sources(ctx: typer.Context) -> None:
    """List configured sources and available connectors."""
    st = _state(ctx)
    where = st.cfg.config_path or "built-in defaults (no hounder.toml found)"
    st.out.print(Text(f"config: {where}"))
    table = _table("Configured sources", "name", "connector", "url", "enabled", "limit")
    for s in st.cfg.sources:
        table.add_row(
            _cell(s.name),
            _cell(s.connector),
            _cell(redact_url(s.url), 80),
            "yes" if s.enabled else "no",
            str(s.limit or "-"),
        )
    st.out.print(table)
    conn = _table("Available connectors", "name", "network", "description")
    for name, cls in available_connectors().items():
        conn.add_row(name, "yes" if cls.requires_network else "offline", cls.description)
    st.out.print(conn)
    with service.open_storage(st.cfg) as storage:
        stats = storage.stats()
    st.out.print(Text("database: " + ", ".join(f"{k}={v}" for k, v in stats.items())))


# --------------------------------------------------------------------------------------
# collect


@app.command()
@handle_errors
def collect(
    ctx: typer.Context,
    source: Annotated[
        list[str] | None,
        typer.Option(
            "--source", "-s", help="Configured source name (repeatable; default: all enabled)"
        ),
    ] = None,
    input_path: Annotated[
        Path | None,
        typer.Option(
            "--input", "-i", exists=True, help="Import a permitted local dataset (offline)"
        ),
    ] = None,
    limit: Annotated[
        int | None, typer.Option("--limit", "-n", min=1, help="Max records per source")
    ] = None,
    since: Annotated[
        str | None, typer.Option(help="Only records published at/after (ISO, UTC)")
    ] = None,
    until: Annotated[
        str | None, typer.Option(help="Only records published at/before (ISO, UTC)")
    ] = None,
) -> None:
    """Start an authorised collection job (or import a local dataset with --input)."""
    st = _state(ctx)
    window = CollectionWindow(limit, parse_when(since), parse_when(until, end_of_day=True))
    with service.open_storage(st.cfg) as storage:
        if input_path is not None:
            if source:
                raise HounderError("use either --source or --input, not both")
            # offline by construction: the local connector is never handed a network session
            summaries = [service.import_input(st.cfg, storage, input_path, window)]
        else:
            with service.open_session(st.cfg, storage) as session:
                summaries = service.collect_sources(st.cfg, storage, session, source, window)
    table = _table(
        "Collection runs", "source", "connector", "run", "status", "new", "seen", "error"
    )
    for s in summaries:
        status = Text(s.status, style="green" if s.status == "ok" else "bold red")
        table.add_row(
            _cell(s.source),
            s.connector,
            str(s.run_id),
            status,
            str(s.items_new),
            str(s.items_seen),
            _cell(s.error or "", 120),
        )
    st.out.print(table)
    if any(s.status != "ok" for s in summaries):
        raise typer.Exit(1)


# --------------------------------------------------------------------------------------
# analyze


def _render_analysis(out: Console, summary: dict[str, Any]) -> None:
    out.print(
        Text(f"analysed {summary['items_analyzed']} records: {', '.join(summary['analyses'])}")
    )
    if "links" in summary:
        lk = summary["links"]
        out.print(
            Text(
                f"links: {lk['total']} total, {lk['unique_destinations']} unique destinations, "
                f"{lk['unique_registered_domains']} registrable domains, by severity {lk['by_severity']}"
            )
        )
        top = _table("Top registrable domains", "domain", "links")
        for domain, n in lk["top_domains"]:
            top.add_row(_cell(domain), str(n))
        out.print(top)
        if lk["flagged"]:
            flagged = _table("Flagged links (medium+)", "severity", "url", "flags", "record")
            for f in lk["flagged"][:40]:
                flagged.add_row(
                    Text(f["severity"], style=SEV_STYLE[f["severity"]]),
                    _cell(f["url"], 90),
                    _cell(", ".join(f["flags"])),
                    str(f["item_id"]),
                )
            out.print(flagged)
    if "entities" in summary:
        ent = summary["entities"]
        table = _table(
            f"Entities ({ent['total']}, {ent['defanged']} defanged)", "kind", "count", "top values"
        )
        for kind, count in ent["by_kind"].items():
            values = ", ".join(f"{v} ({n})" for v, n in ent["top_values"][kind][:5])
            table.add_row(kind, str(count), _cell(values, 120))
        out.print(table)
    if "duplicates" in summary:
        dup = _table(
            f"Duplicate groups ({len(summary['duplicates'])})", "reason", "records", "sources"
        )
        for g in summary["duplicates"][:40]:
            dup.add_row(
                g["reason"], ", ".join(map(str, g["item_ids"])), _cell(", ".join(g["sources"]))
            )
        out.print(dup)
    if "timeline" in summary:
        tl = _table(
            "Timeline (records per day; * = collection time, no publish date)",
            "when",
            "source",
            "title",
        )
        for e in summary["timeline"]["entries"][-30:]:
            tl.add_row(
                e["when"][:16] + ("*" if e["estimated"] else ""),
                _cell(e["source"]),
                _cell(e["title"], 80),
            )
        out.print(tl)
    if "metadata" in summary:
        meta = _table("Metadata summary", "field", "value")
        for key, value in summary["metadata"].items():
            meta.add_row(key, _cell(json.dumps(value, default=str), 140))
        out.print(meta)
    if "qr" in summary:
        qr = _table("QR codes", "file", "risk", "type", "payload (redacted)", "why")
        for r in summary["qr"]:
            if r["error"]:
                qr.add_row(_cell(Path(r["file"]).name), "-", "error", _cell(r["error"]), "")
            for c in r["codes"]:
                qr.add_row(
                    _cell(Path(r["file"]).name),
                    Text(c["risk"], style=SEV_STYLE[c["risk"]]),
                    c["type"],
                    _cell(c["payload"], 70),
                    _cell("; ".join(f["message"] for f in c["flags"]), 120),
                )
            if not r["error"] and not r["codes"]:
                qr.add_row(_cell(Path(r["file"]).name), "-", "none", "no QR code found", "")
        out.print(qr)


def _write_report(summary: dict[str, Any], path: Path, fmt: ReportFormat) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt is ReportFormat.json:
        path.write_text(json.dumps(summary, indent=2, ensure_ascii=False, default=str), "utf-8")
        return
    from hounder.export import md  # markdown escaping shared with exports

    lines = [
        "# Hounder analysis report",
        "",
        f"Generated {md(summary['generated_at'])}; "
        f"{summary['items_analyzed']} records; analyses: {md(', '.join(summary['analyses']))}",
        "",
    ]
    for section, body in summary.items():
        if section in {"generated_at", "items_analyzed", "analyses"}:
            continue
        lines += [
            f"## {md(section)}",
            "",
            "```json",
            safe_text(json.dumps(body, indent=2, default=str)),
            "```",
            "",
        ]
    path.write_text("\n".join(lines), "utf-8")


@app.command()
@handle_errors
def analyze(
    ctx: typer.Context,
    links: Annotated[bool, typer.Option("--links", help="Extract and assess URLs")] = False,
    entities: Annotated[
        bool, typer.Option("--entities", help="Extract indicators/entities")
    ] = False,
    qr: Annotated[
        list[Path] | None,
        typer.Option("--qr", exists=True, help="Decode QR codes in local images/dirs (repeatable)"),
    ] = None,
    timeline: Annotated[bool, typer.Option("--timeline", help="Chronological view")] = False,
    duplicates: Annotated[
        bool, typer.Option("--duplicates", help="Cross-record duplicates")
    ] = False,
    metadata: Annotated[bool, typer.Option("--metadata", help="Summarise record metadata")] = False,
    source: Annotated[
        list[str] | None, typer.Option("--source", "-s", help="Limit to sources")
    ] = None,
    since: Annotated[str | None, typer.Option(help="Records at/after (ISO, UTC)")] = None,
    until: Annotated[str | None, typer.Option(help="Records at/before (ISO, UTC)")] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write a report file")
    ] = None,
    fmt: Annotated[
        ReportFormat, typer.Option("--format", "-f", help="Report format")
    ] = ReportFormat.json,
) -> None:
    """Analyse the local research dataset. Runs fully offline (sockets are disabled)."""
    st = _state(ctx)
    options = service.AnalysisOptions(
        links, entities, duplicates, timeline, metadata, list(qr or [])
    )
    if not options.any_selected():
        options.links = options.entities = options.duplicates = True
    corpus_needed = any(
        (options.links, options.entities, options.duplicates, options.timeline, options.metadata)
    )
    with service.open_storage(st.cfg) as storage:
        items = (
            storage.get_items(
                source_names=source,
                since=parse_when(since),
                until=parse_when(until, end_of_day=True),
            )
            if corpus_needed
            else []
        )
        with no_network():
            result = service.compute_analysis(items, options, st.cfg)
        service.persist_analysis(storage, result)
    summary = service.summarize_analysis(result)
    _render_analysis(st.out, summary)
    if output is not None:
        _write_report(summary, output, fmt)
        st.out.print(Text(f"report written to {output}"))


# --------------------------------------------------------------------------------------
# export


@app.command("export")
@handle_errors
def export_command(
    ctx: typer.Context,
    output: Annotated[Path, typer.Option("--output", "-o", help="Destination file")],
    fmt: Annotated[
        ExportFormat, typer.Option("--format", "-f", help="Export format")
    ] = ExportFormat.json,
    source: Annotated[
        list[str] | None, typer.Option("--source", "-s", help="Limit to sources")
    ] = None,
    since: Annotated[str | None, typer.Option(help="Records at/after (ISO, UTC)")] = None,
    until: Annotated[str | None, typer.Option(help="Records at/before (ISO, UTC)")] = None,
    no_defang: Annotated[
        bool, typer.Option("--no-defang", help="Show URLs verbatim in HTML/Markdown")
    ] = False,
) -> None:
    """Export the research dataset with provenance (JSON, CSV, HTML, Markdown)."""
    st = _state(ctx)
    with service.open_storage(st.cfg) as storage:
        bundle = build_bundle(
            storage,
            source_names=source,
            since=parse_when(since),
            until=parse_when(until, end_of_day=True),
        )
    written = export(bundle, fmt.value, output, defang_urls=not no_defang)
    st.out.print(
        Text(f"exported {len(bundle['items'])} records -> " + ", ".join(map(str, written)))
    )


# --------------------------------------------------------------------------------------
# network


@network_app.command("status")
@handle_errors
def network_status_command(ctx: typer.Context) -> None:
    """Display the effective network configuration."""
    st = _state(ctx)
    table = _table("Network status", "setting", "value")
    for key, value in network_status(st.cfg.network):
        table.add_row(key, _cell(value, 120))
    st.out.print(table)


@network_app.command("validate")
@handle_errors
def network_validate_command(ctx: typer.Context) -> None:
    """Validate transport configuration against each enabled connector."""
    st = _state(ctx)
    findings = validate_network(st.cfg)
    table = _table("Network validation", "level", "check", "finding")
    for f in findings:
        table.add_row(Text(f.level, style=LEVEL_STYLE[f.level]), f.check, _cell(f.message, None))
    st.out.print(table)
    if any(f.level == "error" for f in findings):
        raise typer.Exit(1)


@network_app.command("test")
@handle_errors
def network_test_command(
    ctx: typer.Context,
    url: Annotated[
        str | None, typer.Argument(help="URL to probe (default: network.test_url)")
    ] = None,
) -> None:
    """Test connectivity through the configured transport (audited like any request)."""
    st = _state(ctx)
    with (
        service.open_storage(st.cfg) as storage,
        service.open_session(st.cfg, storage) as session,
        session.attributed("network-test", None),
    ):
        result = probe_connectivity(session, url or st.cfg.network.test_url)
    style = "green" if result.ok else "bold red"
    timing = f" in {result.elapsed_ms:.0f} ms" if result.elapsed_ms is not None else ""
    st.out.print(
        Text(
            safe_text(f"{'OK' if result.ok else 'FAIL'} {result.url}: {result.message}{timing}"),
            style=style,
        )
    )
    if not result.ok:
        raise typer.Exit(1)


@network_app.command("audit")
@handle_errors
def network_audit_command(
    ctx: typer.Context,
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, help="Most recent events")] = 50,
) -> None:
    """Display recorded network events (every request, including refusals and failures)."""
    st = _state(ctx)
    with service.open_storage(st.cfg) as storage:
        events = storage.list_network_events(limit)
    table = _table(
        "Network audit (newest first)",
        "time (UTC)",
        "connector",
        "run",
        "outcome",
        "status",
        "bytes",
        "ms",
        "url",
        "proxy",
        "error",
    )
    for e in events:
        table.add_row(
            e["ts"].strftime("%Y-%m-%d %H:%M:%S"),
            _cell(e["connector"]),
            str(e["run_id"] or "-"),
            e["outcome"],
            str(e["status_code"] or "-"),
            str(e["bytes_received"]),
            f"{e['elapsed_ms']:.0f}" if e["elapsed_ms"] is not None else "-",
            _cell(e["url"], 80),
            _cell(e["proxy"] or "direct", 40),
            _cell(e["error"] or "", 80),
        )
    st.out.print(table)


def main() -> None:
    app()
