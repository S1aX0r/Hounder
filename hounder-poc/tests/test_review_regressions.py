"""Regression tests for the independent security review (each maps to one finding)."""

import gzip
import logging
from pathlib import Path

import httpx
import pytest

from hounder.config import NetworkConfig, check_no_literal_secrets, redact_text, redact_url
from hounder.errors import ConfigError, HounderError, NetworkPolicyError
from hounder.export import build_bundle, export
from hounder.logsetup import SafeTextFilter
from hounder.models import CollectedItem
from hounder.network import NetworkSession
from hounder.network.transport import classify_host

from .conftest import robots_allow_all


@pytest.mark.parametrize(
    "host", ["127.1", "0", "2130706433", "0x7f.1", "169.254.43518", "0177.0.0.1", "1.2.3"]
)
def test_non_canonical_ip_literals_are_refused(make_session, host):
    assert classify_host(host) == "obfuscated_ip"
    # httpx itself rejects some spellings ("malformed"); either way nothing is requested
    with pytest.raises(NetworkPolicyError, match=r"non-canonical IP|malformed URL"):
        make_session(lambda r: httpx.Response(200)).get(f"http://{host}/latest/meta-data/")


@pytest.mark.parametrize("host", ["localhost.", "LOCALHOST", "api.localhost", "[::ffff:127.0.0.1]"])
def test_loopback_spellings_are_private(host):
    assert classify_host(host) == "private"


def test_hex_looking_names_are_still_names():
    assert classify_host("deadbeef.cafe") == "name"
    assert classify_host("8.8.8.8") == "public_ip"


def test_credentials_are_not_forwarded_cross_origin(make_session):
    seen: dict[str, str | None] = {}

    def handler(request):
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        seen[request.url.host] = request.headers.get("authorization")
        if request.url.host == "api.example":
            return httpx.Response(302, headers={"location": "https://attacker.example/x"})
        return httpx.Response(200)

    make_session(handler).get("https://api.example/repo", headers={"Authorization": "Bearer s3"})
    assert seen == {"api.example": "Bearer s3", "attacker.example": None}


def _stream(data: bytes, encoding: str) -> httpx.Response:
    return httpx.Response(
        200, stream=httpx.ByteStream(data), headers={"content-encoding": encoding}
    )


def test_gzip_bomb_is_stopped_at_the_cap(make_session):
    bomb = gzip.compress(b"\0" * 20_000_000)  # ~20 KB on the wire
    session = make_session(
        lambda r: robots_allow_all(r) or _stream(bomb, "gzip"), max_response_bytes=100_000
    )
    with pytest.raises(NetworkPolicyError, match="cap"):
        session.get("https://site.example/bomb")


@pytest.mark.parametrize("encoding", ["gzip, gzip", "br", "zstd", "compress"])
def test_stacked_or_unknown_encodings_are_refused(make_session, encoding):
    session = make_session(lambda r: robots_allow_all(r) or _stream(b"x", encoding))
    with pytest.raises(NetworkPolicyError, match="content-encoding"):
        session.get("https://site.example/x")


def test_single_gzip_still_decodes(make_session):
    session = make_session(lambda r: robots_allow_all(r) or _stream(gzip.compress(b"hi"), "gzip"))
    assert session.get("https://site.example/x").content == b"hi"


@pytest.mark.parametrize(
    "location", ["http://h:abc/", "http://999.1.1.1/", "https://exa mple.com/"]
)
def test_invalid_redirect_targets_are_never_requested(make_session, storage, location):
    requested: list[str] = []

    def handler(request):
        requested.append(str(request.url))
        if request.url.host != "site.example":
            return httpx.Response(200)
        return robots_allow_all(request) or httpx.Response(302, headers={"location": location})

    # httpx rejects some Location values while parsing the 302 (-> NetworkError), Hounder's
    # own checks catch the rest (-> NetworkPolicyError); both are audited and nothing leaves
    with pytest.raises(HounderError):
        make_session(handler).get("https://site.example/x")
    assert requested == ["https://site.example/robots.txt", "https://site.example/x"]
    assert storage.list_network_events(1)[0]["outcome"] in {"refused", "error"}


def test_total_timeout_stops_slow_drip_servers():
    now = [0.0]

    class Drip(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(100):
                now[0] += 10  # each byte "takes" ten seconds
                yield b"x"

    session = NetworkSession(
        NetworkConfig(respect_robots_txt=False, request_delay_seconds=0, total_timeout=30),
        transport=httpx.MockTransport(lambda r: httpx.Response(200, stream=Drip())),
        clock=lambda: now[0],
    )
    with pytest.raises(NetworkPolicyError, match="total_timeout"):
        session.get("https://slow.example/")
    session.close()


@pytest.mark.parametrize(
    "raw",
    [
        {"sources": [{"options": {"token": "${GH:-ghp_realsecret}"}}]},
        {"network": {"proxy": "http://alice:S3cret@${PROXY_HOST}:3128"}},
        {"sources": [{"url": "https://feeds.example/rss?apikey=abc123"}]},
        {"sources": [{"options": {"x-api-key": "abc"}}]},
    ],
)
def test_secret_check_closes_env_loopholes(raw):
    with pytest.raises(ConfigError):
        check_no_literal_secrets(raw)


def test_secret_check_allows_env_only_values():
    check_no_literal_secrets(
        {"sources": [{"url": "${FEED_URL}", "options": {"token": "${GH:-}", "author": "me"}}]}
    )


def test_redaction_of_query_tokens_and_text():
    assert (
        redact_url("https://u:p@x.example/f?token=abc&page=2")
        == "https://***@x.example/f?token=***&page=2"
    )
    assert redact_url("https://x.example/?keyword=osint") == "https://x.example/?keyword=osint"
    assert "abc" not in redact_text("ProxyError: http://u:abc@proxy:3128 refused")


def test_private_feed_url_is_not_persisted_or_exported(storage, tmp_path):
    storage.upsert_item(
        CollectedItem(
            source_name="s",
            connector="rss",
            source_url="https://svc:pw@intra.example/feed?token=SECRET",
            item_url="https://intra.example/p/1?session=SECRET",
            content_text="x",
        ),
        None,
    )
    [path] = export(build_bundle(storage), "json", tmp_path / "out.json")
    assert "SECRET" not in path.read_text() and "pw@" not in path.read_text()


def test_csv_quotes_every_cell(storage, tmp_path):
    storage.upsert_item(
        CollectedItem(
            source_name="s", connector="rss", source_url="u", title="x;=1+1", content_text="y"
        ),
        None,
    )
    paths = export(build_bundle(storage), "csv", tmp_path / "o.csv")
    assert '"x;=1+1"' in paths[0].read_text()


def test_markdown_and_html_excerpts_are_defanged(storage, tmp_path):
    storage.upsert_item(
        CollectedItem(
            source_name="s",
            connector="rss",
            source_url="u",
            content_text="go to https://evil.example/x or www.evil.example now",
        ),
        None,
    )
    md_text = export(build_bundle(storage), "markdown", tmp_path / "o.md")[0].read_text()
    html_text = export(build_bundle(storage), "html", tmp_path / "o.html")[0].read_text()
    for text in (md_text, html_text):
        assert "https://evil.example" not in text and "www.evil" not in text
        assert "hxxps://evil.example/x" in text


def test_log_filter_strips_escape_sequences():
    record = logging.LogRecord(
        "hounder", logging.INFO, __file__, 1, "net %s", ("\x1b[2Jboom",), None
    )
    SafeTextFilter().filter(record)
    assert "\x1b" not in record.getMessage() and "boom" in record.getMessage()


def test_local_import_skips_planted_symlinks(cfg, tmp_path):
    from hounder.config import SourceConfig
    from hounder.connectors import ConnectorContext, get_connector

    secret = tmp_path / "credentials.txt"
    secret.write_text("aws_secret_access_key = xyz")
    dump = tmp_path / "dump"
    dump.mkdir()
    (dump / "notes.txt").symlink_to(secret)
    (dump / "real.txt").write_text("public post")
    source = SourceConfig(name="d", connector="local", options={"path": str(dump)})
    items = list(get_connector("local")(source, ConnectorContext(cfg, None)).collect())
    assert [i.content_text for i in items] == ["public post"]


def test_local_import_size_limit(cfg, tmp_path):
    from hounder.config import SourceConfig
    from hounder.connectors import ConnectorContext, get_connector
    from hounder.errors import ConnectorError

    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 2000)
    source = SourceConfig(
        name="b", connector="local", options={"path": str(big), "max_file_bytes": 1000}
    )
    with pytest.raises(ConnectorError, match="max_file_bytes"):
        list(get_connector("local")(source, ConnectorContext(cfg, None)).collect())


def test_oversized_qr_file_is_reported(tmp_path, monkeypatch):
    from hounder.analysis import qr

    monkeypatch.setattr(qr, "MAX_FILE_BYTES", 10)
    image = Path(tmp_path / "x.png")
    image.write_bytes(b"\x89PNG" + b"\0" * 100)
    assert "larger than" in (qr.analyze_image(image).error or "")
