import time

import pytest

from hounder.analysis.entities import extract_entities


def values(text: str, kind: str) -> list[str]:
    return [e.value for e in extract_entities(text, [kind])]


def test_ipv4_validation_and_version_strings():
    text = (
        "C2 198.51.100.23, internal 10.0.0.1; not 999.1.1.1 nor 1.2.3.4.5. "
        "Affected versions 2.3.0.10 and prior; firmware 1.21.0.6, 1.24.0.12 and 2.0.0.20. "
        "Version 2 of the loader used 203.0.113.9."
    )
    assert sorted(values(text, "ipv4")) == ["10.0.0.1", "198.51.100.23", "203.0.113.9"]


def test_ipv6_rejects_times_and_macs():
    text = "beacon 2001:db8:4f::23 at 12:30:45 from aa:bb:cc:dd:ee:ff"
    assert values(text, "ipv6") == ["2001:db8:4f::23"]


def test_domains_skip_filenames_and_keep_real_hosts():
    text = (
        "Payload setup.py, README.md, archive.zip; hosted on files.evil.zip and bad-site.example.top. "
        "Redirect https://r.example.com/?next=https%3A%2F%2Fpayroll.example.com%2F "
        "Mail user@mail.example.net."
    )
    assert values(text, "domain") == [
        "bad-site.example.top",
        "files.evil.zip",
        "payroll.example.com",
        "r.example.com",
    ]


def test_defanged_indicators_are_marked():
    found = extract_entities(
        "ioc: evil[.]example[.]net and hxxp://203.0.113.5/x", ["domain", "ipv4"]
    )
    assert {(e.kind, e.value, e.defanged) for e in found} == {
        ("domain", "evil.example.net", True),
        ("ipv4", "203.0.113.5", False),
    }


def test_hashes_cves_attack_hashtags_emails():
    text = (
        "md5 d41d8cd98f00b204e9800998ecf8427e, not 0123456789abcdef0123456789abcdef0; "
        "sha256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855. "
        "cve-2024-3094 T1566.001 T1059 #Ransomware #1 &#39; page#anchor Admin@Example.COM user@localhost"
    )
    assert values(text, "md5") == ["d41d8cd98f00b204e9800998ecf8427e"]
    assert values(text, "sha256") == [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ]
    assert values(text, "cve") == ["CVE-2024-3094"]
    assert values(text, "attack_technique") == ["T1059", "T1566.001"]
    assert values(text, "hashtag") == ["#ransomware"]
    assert values(text, "email") == ["admin@example.com"]


def test_unknown_kind_rejected():
    with pytest.raises(ValueError, match="unknown entity kinds"):
        extract_entities("x", ["phone"])


@pytest.mark.parametrize(
    "hostile",
    [
        "a" * 200_000,
        "a." * 100_000,
        "1." * 100_000,
        "version " + "1 and " * 20_000 + "198.51.100.5",
        ":" * 100_000,
        "-" * 50_000 + ".com",
        "http://" + "a" * 100_000,
    ],
)
def test_no_catastrophic_backtracking(hostile):
    started = time.perf_counter()
    extract_entities(hostile)
    assert time.perf_counter() - started < 3.0
