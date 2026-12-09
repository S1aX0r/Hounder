import struct
import zlib
from pathlib import Path

import pytest

from hounder.analysis.qr import (
    analyze_image,
    available_decoders,
    classify_payload,
    iter_images,
    redact_payload,
)

segno = pytest.importorskip("segno")
needs_decoder = pytest.mark.skipif(not available_decoders(), reason="no QR decoder installed")


def make_qr(path: Path, payload: str) -> Path:
    segno.make(payload, error="m").save(str(path), scale=5, border=4)
    return path


def huge_png(path: Path, width: int, height: int) -> Path:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 1, 0, 0, 0, 0)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IEND", b""))
    return path


@needs_decoder
def test_decode_and_assess_images(tmp_path):
    make_qr(tmp_path / "login.png", "https://microsoft.com/devicelogin")
    make_qr(tmp_path / "wifi.png", "WIFI:T:WPA;S:Cafe;P:hunter2;;")
    (tmp_path / "notes.txt").write_text("not an image")
    images = iter_images([tmp_path])
    assert [p.name for p in images] == ["login.png", "wifi.png"]
    results = {r.path.name: r for r in (analyze_image(p) for p in images)}
    [(decode, login)] = results["login.png"].findings
    assert decode.payload == "https://microsoft.com/devicelogin"
    assert login.risk == "high" and "device_code_login" in {f.code for f in login.flags}
    [(_, wifi)] = results["wifi.png"].findings
    assert wifi.redacted_payload == "WIFI:T:WPA;S:Cafe;P:<redacted>;;"
    assert wifi.details["ssid"] == "Cafe"


def test_broken_and_oversized_images_are_reported_not_raised(tmp_path):
    pytest.importorskip("PIL")
    broken = tmp_path / "broken.png"
    broken.write_bytes(b"\x89PNG\r\n\x1a\ngarbage")
    assert analyze_image(broken).error
    bomb = analyze_image(huge_png(tmp_path / "bomb.png", 8000, 8000))
    assert bomb.error and "too large" in bomb.error


@pytest.mark.parametrize(
    ("payload", "ptype", "code", "risk"),
    [
        ("tg://login?token=AQAB", "app_link", "session_authorization", "high"),
        ("https://t.me/+AbCdEf", "url", "join_invite", "high"),
        ("https://t.me/joinchat/AbCdEf", "url", "join_invite", "high"),
        ("https://chat.whatsapp.com/Invite123", "url", "join_invite", "medium"),
        ("https://discord.com/ra/abcdef", "url", "session_authorization", "high"),
        ("2@AbCdEfGhIjKlMn==,pubkey,idkey,secret", "device_link", "session_authorization", "high"),
        ("otpauth://totp/A:b?secret=JBSWY3DP&issuer=A", "otp_seed", "secret_material", "high"),
        (
            "itms-services://?action=download-manifest&url=https://x.example/m.plist",
            "app_install",
            "app_install",
            "high",
        ),
        ("bitcoin:bc1qexample?amount=1", "crypto_payment", "payment_request", "medium"),
        ("BCD\n002\n1\nSCT\n\nACME\nDE00", "sepa_payment", "payment_request", "medium"),
        ("SMSTO:+15550100:STOP", "sms", "prefilled_sms", "medium"),
        ("https://bit.ly/abc", "url", "shortener", "medium"),
        ("javascript:alert(1)", "script_or_data", "non_web_scheme", "high"),
    ],
)
def test_payload_classification(payload, ptype, code, risk):
    a = classify_payload(payload)
    assert a.payload_type == ptype
    assert code in {f.code for f in a.flags}
    assert a.risk == risk


def test_plain_payloads():
    assert classify_payload("BEGIN:VCARD\nFN:Alice\nEND:VCARD").payload_type == "contact"
    text = classify_payload("hello there")
    assert text.payload_type == "text" and text.risk == "info"
    with_url = classify_payload("visit hxxps://evil[.]example[.]top/pay")
    assert with_url.payload_type == "text_with_url" and with_url.details["urls"]


def test_redaction():
    assert (
        redact_payload("otpauth://totp/A?secret=S3CR3T&issuer=A")
        == "otpauth://totp/A?secret=<redacted>&issuer=A"
    )
    assert redact_payload("WIFI:S:My;ap:x;P:pw\\;still;;") == "WIFI:S:My;ap:x;P:<redacted>;;"
    assert (
        redact_payload("https://example.com/?secret=1&q=2") == "https://example.com/?secret=***&q=2"
    )
    assert (
        redact_payload("otpauth-migration://offline?data=CjEKCkhlbGxv")
        == "otpauth-migration://offline?data=<redacted>"
    )


def test_authenticator_export_is_a_secret():
    a = classify_payload("otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8")
    assert a.payload_type == "otp_seed" and a.risk == "high"
    assert "CjEK" not in a.redacted_payload


def test_malformed_payload_does_not_raise():
    assert classify_payload("otpauth://[x").payload_type == "otp_seed"
    assert classify_payload("https://[broken").payload_type == "url"


def test_format_allow_list_blocks_postscript_disguised_as_png(tmp_path):
    pytest.importorskip("PIL")
    fake = tmp_path / "qr.png"
    fake.write_bytes(b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 10 10\n{} loop\n")
    result = analyze_image(fake)
    assert result.error and "cannot identify" in result.error.lower()


def test_iter_images_skips_symlinks(tmp_path):
    outside = tmp_path / "outside.png"
    make_qr(outside, "https://example.com/")
    scan = tmp_path / "scan"
    scan.mkdir()
    (scan / "planted.png").symlink_to(outside)
    make_qr(scan / "real.png", "https://example.org/")
    assert [p.name for p in iter_images([scan])] == ["real.png"]
