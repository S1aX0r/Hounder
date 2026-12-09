import httpx
import pytest

from hounder.config import HounderConfig, NetworkConfig, SourceConfig
from hounder.connectors.base import Connector, register
from hounder.errors import NetworkError, NetworkPolicyError
from hounder.network import NetworkSession
from hounder.network.checks import network_status, probe_connectivity, validate_network

from .conftest import robots_allow_all


def ok(request: httpx.Request) -> httpx.Response:
    return robots_allow_all(request) or httpx.Response(200, text="hello")


def test_successful_get_is_audited(make_session, storage):
    session = make_session(ok)
    with session.attributed("rss", None):
        result = session.get("https://site.example/page")
    assert result.status_code == 200 and result.content == b"hello"
    events = storage.list_network_events()
    assert [e["url"] for e in reversed(events)] == [
        "https://site.example/robots.txt",
        "https://site.example/page",
    ]
    assert events[0]["connector"] == "rss" and events[0]["outcome"] == "ok"


def test_robots_disallow_refuses_and_is_audited(make_session, storage):
    def handler(request):
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /private\n")
        return httpx.Response(200, text="x")

    session = make_session(handler)
    session.get("https://site.example/public")
    with pytest.raises(NetworkPolicyError, match=r"robots\.txt"):
        session.get("https://site.example/private/page")
    assert storage.list_network_events(1)[0]["outcome"] == "refused"


@pytest.mark.parametrize(("status", "allowed"), [(404, True), (503, False)])
def test_robots_rfc9309_status_handling(make_session, status, allowed):
    def handler(request):
        if request.url.path == "/robots.txt":
            return httpx.Response(status)
        return httpx.Response(200, text="x")

    session = make_session(handler)
    if allowed:
        assert session.get("https://site.example/a").status_code == 200
    else:
        with pytest.raises(NetworkPolicyError):
            session.get("https://site.example/a")


def test_robots_unreachable_means_disallow(make_session):
    def handler(request):
        if request.url.path == "/robots.txt":
            raise httpx.ConnectError("boom", request=request)
        return httpx.Response(200)

    with pytest.raises(NetworkPolicyError, match=r"robots\.txt"):
        make_session(handler).get("https://site.example/a")


def test_redirects_are_followed_hop_by_hop(make_session, storage):
    def handler(request):
        if request.url.path == "/old":
            return httpx.Response(301, headers={"location": "/new"})
        return ok(request)

    result = make_session(handler).get("https://site.example/old")
    assert result.url == "https://site.example/new"
    assert result.redirect_chain == ["https://site.example/old"]
    statuses = [e["status_code"] for e in storage.list_network_events()]
    assert 301 in statuses and 200 in statuses


def test_https_to_http_downgrade_is_refused(make_session):
    def handler(request):
        if request.url.scheme == "https" and request.url.path == "/go":
            return httpx.Response(302, headers={"location": "http://site.example/plain"})
        return ok(request)

    with pytest.raises(NetworkPolicyError, match="downgrade"):
        make_session(handler).get("https://site.example/go")


def test_redirect_loop_is_capped(make_session):
    def handler(request):
        return robots_allow_all(request) or httpx.Response(302, headers={"location": "/loop"})

    with pytest.raises(NetworkPolicyError, match="redirects"):
        make_session(handler, max_redirects=3).get("https://site.example/loop")


def test_malformed_location_is_refused(make_session):
    def handler(request):
        return robots_allow_all(request) or httpx.Response(302, headers={"location": "http://[bad"})

    with pytest.raises(NetworkPolicyError):
        make_session(handler).get("https://site.example/x")


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://site.example/x",
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://localhost:8080/",
        "http://10.1.2.3/",
    ],
)
def test_policy_refuses_dangerous_targets(make_session, url):
    with pytest.raises(NetworkPolicyError):
        make_session(ok).get(url)


def test_private_targets_can_be_allowed_explicitly(make_session):
    assert make_session(ok, allow_private_addresses=True).get("http://10.1.2.3/").status_code == 200


def test_size_cap_declared_and_streamed(make_session):
    def handler(request):
        if request.url.path == "/declared":
            return httpx.Response(200, content=b"x" * 50, headers={"content-length": "999999"})
        return robots_allow_all(request) or httpx.Response(200, content=b"y" * 5000)

    session = make_session(handler, max_response_bytes=1000)
    with pytest.raises(NetworkPolicyError, match="cap"):
        session.get("https://site.example/declared")
    with pytest.raises(NetworkPolicyError, match="cap"):
        session.get("https://site.example/streamed")


def test_transport_errors_become_network_errors(make_session, storage):
    def handler(request):
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(NetworkError, match="ReadTimeout"):
        make_session(handler).get("https://site.example/a")
    assert storage.list_network_events(1)[0]["outcome"] == "error"


def test_get_ok_raises_on_http_errors(make_session):
    def handler(request):
        return robots_allow_all(request) or httpx.Response(500)

    with pytest.raises(NetworkError, match="HTTP 500"):
        make_session(handler).get_ok("https://site.example/a")


def test_politeness_delay_per_host():
    now = [100.0]
    slept: list[float] = []

    def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    session = NetworkSession(
        NetworkConfig(request_delay_seconds=2, respect_robots_txt=False),
        transport=httpx.MockTransport(lambda r: httpx.Response(200)),
        clock=lambda: now[0],
        sleep=fake_sleep,
    )
    session.get("https://a.example/1")
    session.get("https://a.example/2")
    session.get("https://b.example/1")
    assert slept == [2.0]
    session.close()


def test_proxy_credentials_are_redacted_in_audit(storage):
    cfg = NetworkConfig(proxy="http://user:pw@proxy.example:3128", respect_robots_txt=False)
    session = NetworkSession(cfg, sink=storage.record_network_event)
    with pytest.raises(NetworkPolicyError):
        session.get("file:///x")  # refused before any connection; still audited
    event = storage.list_network_events(1)[0]
    assert event["proxy"] == "http://***@proxy.example:3128"
    session.close()


def test_probe_connectivity(make_session):
    result = probe_connectivity(make_session(ok), "https://site.example/")
    assert result.ok and result.status_code == 200
    failed = probe_connectivity(make_session(ok), "file:///etc/hosts")
    assert not failed.ok


def test_status_and_validation_findings(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://corp-proxy:8080")

    @register
    class OwnTransportConnector(Connector):
        name = "test-own-transport"
        uses_network_layer = False

        def collect(self):
            yield from ()

    cfg = HounderConfig(
        network=NetworkConfig(proxy="socks5://127.0.0.1:9050", verify_tls=False),
        sources=[SourceConfig(name="x", connector="test-own-transport", url="https://x.example")],
    )
    status = dict(network_status(cfg.network))
    assert "proxy-side" in status["dns"] and "DISABLED" in status["tls"]
    findings = {(f.level, f.check) for f in validate_network(cfg)}
    assert ("error", "tls") in findings
    assert ("info", "dns") in findings  # socks5:// -> recommend socks5h://
    assert ("info", "environment") in findings  # HTTPS_PROXY present but ignored
    assert ("warn", "connector") in findings  # own transport bypasses the layer
