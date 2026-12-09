import base64
import importlib.util
import json
from datetime import UTC, datetime

import httpx
import pytest

from hounder.config import SourceConfig
from hounder.connectors import ConnectorContext, get_connector
from hounder.connectors.rss import parse_feed
from hounder.errors import ConfigError, ConnectorError

from .conftest import EXAMPLES, robots_allow_all

FEED = (EXAMPLES / "threat-feed.xml").read_bytes()


def run(connector: str, url: str, cfg, session, **options):
    source = SourceConfig(name="src", connector=connector, url=url, options=options)
    return list(get_connector(connector)(source, ConnectorContext(cfg, session)).collect())


def test_rss_connector_maps_entries(cfg, make_session):
    def handler(request):
        return robots_allow_all(request) or httpx.Response(
            200, content=FEED, headers={"content-type": "application/rss+xml"}
        )

    items = run("rss", "https://intel.example.com/feed.xml", cfg, make_session(handler))
    assert len(items) == 3
    first = items[0]
    assert first.title == "Phishing kit targets payroll portals"
    assert first.published_at == datetime(2026, 12, 1, 9, 30, tzinfo=UTC)
    assert first.metadata["guid"] == "intel-2026-12-01-payroll"
    assert first.metadata["tags"] == ["phishing", "credential-theft"]
    assert "https://cdn.example.net/files/salary-review.pdf.exe" in first.metadata["raw_links"]
    assert "hxxps://payroll-login[.]example[.]top" in first.content_text  # kept as written
    assert first.source_url == "https://intel.example.com/feed.xml"
    assert len(first.retrieval_sha256 or "") == 64


def test_feed_body_that_looks_like_a_local_path_is_not_opened(tmp_path):
    """Regression: feedparser.parse(bytes) would open() the bytes as a file path."""
    local = tmp_path / "victim.xml"
    local.write_bytes(FEED)
    body = str(local).encode()
    with pytest.raises(ConnectorError, match="not a parseable feed"):
        list(parse_feed(body, source_name="s", connector="rss", feed_url="https://x.example/"))


def test_garbage_feed_raises():
    with pytest.raises(ConnectorError):
        list(parse_feed(b"\x00\x01 not xml <<<", source_name="s", connector="rss", feed_url="u"))


PAGE = b"""<!doctype html><html lang="en"><head><title>Ignored</title>
<meta property="og:title" content="Breach notice">
<meta name="description" content="Details">
<meta property="article:published_time" content="2026-12-07T10:00:00Z">
<meta name="author" content="Security Team">
<link rel="canonical" href="/notices/1">
<script>window.tracker = 'https://tracker.example/pixel'</script>
</head><body><nav>menu</nav><h1>Breach <b>notice</b></h1><p>Contact <a href="mailto:sec@example.com">us</a>
or see <a href="/faq">FAQ</a>.</p><img src="/img/logo.png"></body></html>"""


def test_web_connector_extracts_metadata(cfg, make_session):
    def handler(request):
        return robots_allow_all(request) or httpx.Response(
            200, content=PAGE, headers={"content-type": "text/html; charset=utf-8"}
        )

    [item] = run("web", "https://corp.example.com/notices/1?ref=x", cfg, make_session(handler))
    assert item.title == "Breach notice"
    assert item.item_url == "https://corp.example.com/notices/1"
    assert item.author == "Security Team"
    assert item.published_at == datetime(2026, 12, 7, 10, tzinfo=UTC)
    assert "Breach notice" in item.content_text and "tracker" not in item.content_text
    assert "https://corp.example.com/faq" in item.metadata["raw_links"]
    assert item.metadata["image_urls"] == ["https://corp.example.com/img/logo.png"]
    assert item.metadata["lang"] == "en"


def test_web_connector_rejects_non_html(cfg, make_session):
    def handler(request):
        return robots_allow_all(request) or httpx.Response(
            200, content=b"%PDF-1.7", headers={"content-type": "application/pdf"}
        )

    with pytest.raises(ConnectorError, match="expected HTML"):
        run("web", "https://corp.example.com/a.pdf", cfg, make_session(handler))


def _github_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path == "/repos/acme/tool":
        return httpx.Response(
            200,
            json={
                "id": 42,
                "full_name": "acme/tool",
                "html_url": "https://github.com/acme/tool",
                "description": "A tool",
                "pushed_at": "2026-12-01T00:00:00Z",
                "owner": {"login": "acme"},
                "topics": ["osint"],
                "license": {"spdx_id": "GPL-3.0"},
                "stargazers_count": 7,
            },
        )
    if path == "/repos/acme/tool/readme":
        content = base64.b64encode(b"# tool\nDocs at https://docs.example.org/tool").decode()
        return httpx.Response(200, json={"encoding": "base64", "content": content})
    if path == "/repos/acme/tool/releases":
        return httpx.Response(
            200,
            json=[
                {
                    "id": 9,
                    "tag_name": "v1.0",
                    "name": "First",
                    "body": "Fixes CVE-2026-1111",
                    "published_at": "2026-12-02T00:00:00Z",
                    "html_url": "https://github.com/acme/tool/releases/v1.0",
                    "author": {"login": "dev"},
                    "assets": [
                        {
                            "name": "tool.tar.gz",
                            "size": 10,
                            "browser_download_url": "https://github.com/acme/tool/releases/download/v1.0/tool.tar.gz",
                        }
                    ],
                }
            ],
        )
    return httpx.Response(404)


def test_github_connector(cfg, make_session, monkeypatch):
    seen_auth: list[str | None] = []

    def handler(request):
        seen_auth.append(request.headers.get("authorization"))
        assert request.url.host == "api.github.com"
        return _github_handler(request)

    monkeypatch.setenv("TEST_GH_TOKEN", "t0k3n")
    repo, release = run(
        "github",
        "https://github.com/acme/tool",
        cfg,
        make_session(handler),
        token_env="TEST_GH_TOKEN",
    )
    assert repo.title == "acme/tool" and "docs.example.org" in repo.content_text
    assert repo.metadata["guid"] == "github:repo:42@2026-12-01T00:00:00Z"
    assert repo.metadata["license"] == "GPL-3.0"
    assert release.title == "acme/tool v1.0: First"
    assert release.metadata["raw_links"][0].endswith("tool.tar.gz")
    assert seen_auth and all(a == "Bearer t0k3n" for a in seen_auth)  # no robots.txt fetched


def test_github_rate_limit_message(cfg, make_session):
    def handler(request):
        return httpx.Response(
            403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1765000000"}
        )

    with pytest.raises(ConnectorError, match="rate limit"):
        run("github", "https://github.com/acme/tool", cfg, make_session(handler))


def test_github_url_validation(cfg, make_session):
    with pytest.raises(ConfigError, match="OWNER/REPO"):
        run(
            "github",
            "https://gitlab.com/acme/tool",
            cfg,
            make_session(lambda r: httpx.Response(404)),
        )


def test_local_import_of_examples_directory(cfg):
    items = run("local", "", cfg, None, path=str(EXAMPLES))
    by_name = {i.source_url.rsplit("/", 1)[-1] for i in items}
    assert by_name == {"aggregator.atom", "notes.jsonl", "threat-feed.xml"}
    note = next(i for i in items if i.metadata.get("guid") == "note-001")
    assert note.metadata["extra"] == {"collected_by": "manual review"}
    assert note.published_at == datetime(2026, 12, 4, 18, 20, tzinfo=UTC)
    forum = next(i for i in items if i.metadata.get("guid") == "note-002")
    assert forum.metadata["tags"] == ["leak", "config"]


def test_local_import_csv_json_and_errors(cfg, tmp_path):
    (tmp_path / "a.csv").write_text("title,content\nT,=cmd|' /C calc'!A0\n", encoding="utf-8")
    (tmp_path / "b.json").write_text(json.dumps({"items": [{"text": "hello"}]}), encoding="utf-8")
    items = run("local", "", cfg, None, path=str(tmp_path))
    assert [i.content_text for i in items] == ["=cmd|' /C calc'!A0", "hello"]
    (tmp_path / "bad.jsonl").write_text('{"title": "no content"}\n', encoding="utf-8")
    with pytest.raises(ConnectorError, match="content"):
        run("local", "", cfg, None, path=str(tmp_path / "bad.jsonl"))
    with pytest.raises(ConnectorError, match="not found"):
        run("local", "", cfg, None, path=str(tmp_path / "missing.csv"))


def test_example_mastodon_plugin(cfg, make_session):
    spec = importlib.util.spec_from_file_location(
        "mastodon_tag", EXAMPLES / "plugins" / "mastodon_tag.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def handler(request):
        return httpx.Response(
            200,
            json=[
                {
                    "uri": "https://social.example/users/a/statuses/1",
                    "url": "https://social.example/@a/1",
                    "created_at": "2026-12-06T12:00:00.000Z",
                    "account": {"acct": "a"},
                    "content": '<p>New <a href="https://phish.example.net/x">kit</a> #osint</p>',
                    "tags": [{"name": "osint"}],
                }
            ],
        )

    source = SourceConfig(
        name="m", connector="mastodon-tag", url="https://social.example/api/v1/timelines/tag/osint"
    )
    [item] = module.MastodonTagConnector(
        source, ConnectorContext(cfg, make_session(handler))
    ).collect()
    assert item.author == "a" and item.metadata["tags"] == ["osint"]
    assert "https://phish.example.net/x" in item.metadata["raw_links"]
