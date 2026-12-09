import pytest

from hounder.analysis.links import (
    analyze_url,
    defang,
    extract_urls,
    known_tlds,
    normalize_url,
    refang,
    registered_domain,
)


def codes(url: str) -> set[str]:
    return {f.code for f in analyze_url(url).flags}


def test_tld_snapshot_is_packaged():
    # guards against packaging/ignore rules silently dropping the data file from the wheel
    tlds = known_tlds()
    assert len(tlds) > 1400 and {"com", "zip", "xn--p1ai", "onion"} <= tlds


def test_refang_and_defang_roundtrip():
    assert refang("hxxps://evil[.]example[dot]com/a") == "https://evil.example.com/a"
    assert refang("hXXp[:]//x(.)example{.}org") == "http://x.example.org"
    assert defang("https://evil.example.com/a.b") == "hxxps://evil[.]example[.]com/a.b"
    assert refang(defang("https://a.example.net/x")) == "https://a.example.net/x"


def test_extract_urls_trims_and_marks_defanged():
    text = (
        "See (https://example.com/a?b=1). Also [link](https://example.org/x), "
        "www.example.net/path, and hxxps://bad[.]example[.]top/login."
    )
    assert extract_urls(text) == [
        ("https://example.com/a?b=1", False),
        ("https://example.org/x", False),
        ("http://www.example.net/path", False),
        ("https://bad.example.top/login", True),
    ]
    assert extract_urls("short https://t.co ok") == [("https://t.co", False)]
    assert extract_urls("not a url: http:// or https://[broken") == []


def test_normalize_url():
    assert (
        normalize_url("HTTPS://Example.COM:443/a?utm_source=x&b=2&a=1&fbclid=z#frag")
        == "https://example.com/a?a=1&b=2"
    )
    assert normalize_url("http://user:pw@example.com:8080") == "http://example.com:8080/"
    assert normalize_url("https://bücher.example/") == "https://xn--bcher-kva.example/"
    assert normalize_url("https://[bad") == "https://[bad"


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("a.b.example.co.uk", "example.co.uk"),
        ("www.example.com", "example.com"),
        ("evil.github.io", "evil.github.io"),
        ("bucket.s3.amazonaws.com", "bucket.s3.amazonaws.com"),
        ("203.0.113.9", "203.0.113.9"),
        ("localhost", "localhost"),
    ],
)
def test_registered_domain(host, expected):
    assert registered_domain(host) == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://paypal.com@198.51.100.7/", {"userinfo", "internal_ip_host", "plain_http"}),
        ("https://8.8.8.8/x", {"ip_host"}),
        ("https://xn--pple-43d.com/", {"mixed_script"}),  # Cyrillic a + Latin pple
        ("https://xn--bcher-kva.example/", {"punycode", "unknown_tld"}),
        ("https://bit.ly/abc", {"shortener"}),
        ("https://r.example.com/?u=https%3A%2F%2Fevil.example.net%2F", {"embedded_url"}),
        ("https://cdn.example.com/invoice.pdf.exe", {"double_extension"}),
        ("https://cdn.example.com/setup.msi", {"executable_download"}),
        (
            "https://login.microsoft.com.verify.example.top/",
            {"domain_in_subdomain", "suspicious_tld"},
        ),
        ("https://tenant.github.io/", {"shared_hosting"}),
        ("https://example.com:8443/", {"non_standard_port"}),
        ("javascript:alert(1)", {"non_web_scheme"}),
        ("http://exampleonion7xyz.onion/", {"tor_onion", "plain_http"}),
    ],
)
def test_flags(url, expected):
    assert expected <= codes(url), codes(url)


def test_benign_url_has_no_warnings():
    report = analyze_url("https://www.example.com/docs/page?id=3")
    assert report.max_severity == "info" and not report.flags


def test_severity_and_embedded_targets():
    report = analyze_url("https://r.example.com/out?next=//evil.example.net/x&n=1")
    assert report.embedded_urls == ["https://evil.example.net/x"]
    assert analyze_url("data:text/html;base64,PHNjcmlwdD4=").max_severity == "high"
    assert analyze_url("https://[broken").flags[0].code == "unparseable"
