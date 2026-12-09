import json
import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

from hounder import service
from hounder.cli import app

from .conftest import EXAMPLES

runner = CliRunner()


@pytest.fixture
def config_file(tmp_path: Path) -> Path:
    path = tmp_path / "hounder.toml"
    path.write_text(
        '[general]\ndata_dir = "data"\n[network]\nrequest_delay_seconds = 0\n'
        '[[sources]]\nname = "feed"\nconnector = "rss"\nurl = "https://intel.example.com/feed.xml"\n',
        encoding="utf-8",
    )
    return path


def hounder(config: Path, *args: str):
    result = runner.invoke(app, ["--config", str(config), "-q", *args])
    return result


def test_version_and_help():
    assert "hounder 0.1" in runner.invoke(app, ["--version"]).output
    assert "collect" in runner.invoke(app, ["--help"]).output


def test_offline_end_to_end(config_file, tmp_path):
    collected = hounder(config_file, "collect", "--input", str(EXAMPLES))
    assert collected.exit_code == 0, collected.output
    assert "local-examples" in collected.output

    again = hounder(config_file, "collect", "--input", str(EXAMPLES))
    assert again.exit_code == 0 and " 0 " in again.output  # nothing new on re-import

    report = tmp_path / "report.json"
    analyzed = hounder(
        config_file,
        "analyze",
        "--timeline",
        "--links",
        "--entities",
        "--duplicates",
        "-o",
        str(report),
    )
    assert analyzed.exit_code == 0, analyzed.output
    summary = json.loads(report.read_text())
    assert summary["items_analyzed"] == 6
    assert summary["entities"]["by_kind"]["cve"] >= 1
    assert any(d["reason"] == "identical_content" for d in summary["duplicates"])
    assert any("double_extension" in f["flags"] for f in summary["links"]["flagged"])

    for fmt in ("json", "csv", "markdown", "html"):
        out = tmp_path / f"export.{fmt}"
        exported = hounder(config_file, "export", "-f", fmt, "-o", str(out))
        assert exported.exit_code == 0, exported.output
        assert out.exists()

    assert hounder(config_file, "sources").exit_code == 0
    assert hounder(config_file, "network", "status").exit_code == 0
    assert hounder(config_file, "network", "audit").exit_code == 0


def test_analyze_cannot_open_sockets(config_file, monkeypatch):
    def sneaky(*args, **kwargs):
        socket.create_connection(("example.com", 80), timeout=1)

    monkeypatch.setattr(service, "compute_analysis", sneaky)
    result = hounder(config_file, "analyze")
    assert result.exit_code == 2
    assert "network access is disabled" in result.output


def test_collect_reports_failures_with_exit_code(config_file):
    # the configured source points at a host the (mock-free) policy refuses -> no real traffic
    config_file.write_text(
        config_file.read_text().replace("https://intel.example.com/feed.xml", "http://127.0.0.1/x"),
        encoding="utf-8",
    )
    result = hounder(config_file, "collect")
    assert result.exit_code == 1
    assert "error" in result.output and "loopback" in result.output


def test_bad_config_is_a_clean_error(tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text('[network]\nproxy = "http://u:hunter2@proxy.example:3128"\n', encoding="utf-8")
    result = runner.invoke(app, ["--config", str(bad), "sources"])
    assert result.exit_code == 2
    assert "never commit secrets" in result.output
    assert "hunter2" not in result.output


def test_input_and_source_are_mutually_exclusive(config_file):
    result = hounder(config_file, "collect", "--input", str(EXAMPLES), "-s", "feed")
    assert result.exit_code == 2 and "either --source or --input" in result.output


def test_bad_date_is_rejected(config_file):
    result = hounder(config_file, "analyze", "--since", "last tuesday")
    assert result.exit_code != 0 and "ISO" in result.output
