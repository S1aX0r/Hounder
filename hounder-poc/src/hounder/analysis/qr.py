"""QR-code intelligence: decode local images and assess what the payload would *do*.

Decoding never opens, joins, pays, installs or logs in to anything. The assessment exists to
answer "what happens if someone scans this with a phone?" - which is where QR phishing
("quishing") and session-hijack codes (QRLJacking) do their damage.

Decoder backends, first available wins: ``pyzbar`` (README plan; needs the libzbar0 system
library) then ``zxing-cpp`` (self-contained wheel, handy on macOS).
"""

import re
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from hounder.analysis.links import LinkPolicy, analyze_url, extract_urls
from hounder.config import redact_url
from hounder.errors import HounderError
from hounder.models import Flag, Severity, max_severity, sha256_hex

MAX_PIXELS = 40_000_000  # refuse decompression-bomb sized images before decoding
MAX_FILE_BYTES = 50_000_000
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff"}
RASTER_FORMATS = ["PNG", "JPEG", "GIF", "BMP", "WEBP", "TIFF"]  # never EPS/PS/ICO/PDF


class QRUnavailableError(HounderError):
    pass


@dataclass(frozen=True, slots=True)
class QRDecode:
    payload: str
    decoder: str


@dataclass(slots=True)
class QRAssessment:
    payload_type: str
    flags: list[Flag] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    redacted_payload: str = ""

    @property
    def risk(self) -> Severity:
        return max_severity(self.flags)


@dataclass(slots=True)
class QRImageResult:
    path: Path
    sha256: str
    findings: list[tuple[QRDecode, QRAssessment]] = field(default_factory=list)
    error: str | None = None


# --------------------------------------------------------------------------------------
# decoding


def _decode_pyzbar(image: Any) -> list[str]:
    from pyzbar.pyzbar import ZBarSymbol, decode  # raises ImportError without libzbar

    out = []
    for symbol in decode(image, symbols=[ZBarSymbol.QRCODE]):
        raw: bytes = symbol.data
        try:
            out.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            out.append(raw.decode("latin-1"))
    return out


def _decode_zxing(image: Any) -> list[str]:
    import zxingcpp

    qr_only = zxingcpp.BarcodeFormats(zxingcpp.BarcodeFormat.QRCode)
    results = zxingcpp.read_barcodes(image, formats=qr_only)
    return [r.text for r in results if getattr(r, "valid", True)]


_BACKENDS: list[tuple[str, Callable[[Any], list[str]]]] = [
    ("pyzbar", _decode_pyzbar),
    ("zxing-cpp", _decode_zxing),
]


def available_decoders() -> list[str]:
    names = []
    for name, module in (("pyzbar", "pyzbar.pyzbar"), ("zxing-cpp", "zxingcpp")):
        try:
            __import__(module)
        except (ImportError, OSError):
            continue
        names.append(name)
    return names


def decode_image(path: Path) -> list[QRDecode]:
    try:
        from PIL import Image, ImageOps
    except ImportError as exc:
        raise QRUnavailableError("QR decoding needs Pillow: pip install 'hounder[qr]'") from exc

    # Pillow sniffs the format from the bytes, not the file name: without an allow-list a
    # "qr.png" that is really EPS would be handed to Ghostscript, and ICO decodes inside open().
    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        with Image.open(path, formats=RASTER_FORMATS) as img:
            if img.width * img.height > MAX_PIXELS:
                raise ValueError(f"image too large to decode safely ({img.width}x{img.height})")
            frame = ImageOps.exif_transpose(img).convert("L")
    errors = []
    for name, backend in _BACKENDS:
        try:
            payloads = backend(frame)
        except (ImportError, OSError) as exc:
            errors.append(f"{name}: {exc}")
            continue
        return [QRDecode(p, name) for p in payloads]
    raise QRUnavailableError(
        "no QR decoder available. Linux: apt install libzbar0 && pip install 'hounder[qr]'; "
        "anywhere: pip install 'hounder[qr-portable]'. Tried: " + "; ".join(errors)
    )


# --------------------------------------------------------------------------------------
# payload assessment

_JOIN_HOSTS = {
    "chat.whatsapp.com": "WhatsApp group invite",
    "signal.group": "Signal group link",
    "discord.gg": "Discord server invite",
}
_DEVICE_LOGIN = (
    ("microsoft.com", "/devicelogin"),
    ("login.microsoftonline.com", "/common/oauth2/deviceauth"),
    ("github.com", "/login/device"),
    ("google.com", "/device"),
)
_CRYPTO = ("bitcoin:", "ethereum:", "litecoin:", "monero:", "bitcoincash:", "dogecoin:", "solana:")


_WIFI_PASSWORD = re.compile(r"(?i)((?:^wifi:|;)p:)((?:\\.|[^;])*)")
_WIFI_SSID = re.compile(r"(?i)(?:^wifi:|;)s:((?:\\.|[^;])*)")


def redact_payload(payload: str) -> str:
    """Hide credentials embedded in a payload before it is stored or exported."""
    low = payload.lower()
    if low.startswith("wifi:"):
        return _WIFI_PASSWORD.sub(r"\1<redacted>", payload)
    if low.startswith("otpauth://"):
        return re.sub(r"(?i)([?&]secret=)[^&]*", r"\1<redacted>", payload)
    if low.startswith("otpauth-migration://"):  # Google Authenticator export: every seed
        return re.sub(r"(?i)([?&]data=)[^&]*", r"\1<redacted>", payload)
    if low.startswith(("http://", "https://", "tg://")):
        return redact_url(payload)  # session/login tokens in query strings
    return payload


def _url_flags(url: str, policy: LinkPolicy, assessment: QRAssessment) -> None:
    report = analyze_url(url, policy)
    assessment.flags.extend(report.flags)
    assessment.details.setdefault("urls", []).append(
        {
            "url": redact_url(url),
            "registered_domain": report.registered_domain,
            "embedded": [redact_url(u) for u in report.embedded_urls],
        }
    )
    try:
        parts = urlsplit(url)
    except ValueError:
        return
    host, path = report.host, parts.path.lower()

    def flag(code: str, severity: Severity, message: str) -> None:
        assessment.flags.append(Flag(code, severity, message))

    if host in {"t.me", "telegram.me"} and (path.startswith("/+") or path.startswith("/joinchat")):
        flag("join_invite", "high", "Telegram private invite: scanning joins/exposes your account")
    elif host in _JOIN_HOSTS or (host.endswith("discord.com") and path.startswith("/invite")):
        flag("join_invite", "medium", f"{_JOIN_HOSTS.get(host, 'Discord invite')}: joins a group")
    if host.endswith("discord.com") and path.startswith("/ra/"):
        flag("session_authorization", "high", "Discord remote-auth QR: grants a login session")
    for login_host, login_path in _DEVICE_LOGIN:
        if (host == login_host or host.endswith("." + login_host)) and path.startswith(login_path):
            flag(
                "device_code_login",
                "high",
                "device-code sign-in page: entering a code someone sent you hands them a token",
            )


def classify_payload(payload: str, policy: LinkPolicy | None = None) -> QRAssessment:
    policy = policy or LinkPolicy()
    text = payload.strip()
    low = text.lower()
    a = QRAssessment(payload_type="text", redacted_payload=redact_payload(text))

    def flag(code: str, severity: Severity, message: str) -> None:
        a.flags.append(Flag(code, severity, message))

    if low.startswith(("http://", "https://")):
        a.payload_type = "url"
        _url_flags(text, policy, a)
    elif low.startswith("tg://"):
        a.payload_type = "app_link"
        if low.startswith("tg://login"):
            flag(
                "session_authorization",
                "high",
                "Telegram login token: scanning with a "
                "logged-in app authorises the code's creator on your account (QRLJacking)",
            )
        elif "join" in low or "invite" in low:
            flag("join_invite", "high", "Telegram invite deep link")
        else:
            flag("app_link", "medium", "opens the Telegram app")
    elif low.startswith("sgnl://linkdevice") or re.match(r"^[12]@[\w+/=]{10,},", text):
        a.payload_type = "device_link"
        flag(
            "session_authorization",
            "high",
            "linked-device pairing code: scanning links the "
            "creator's device to the scanner's messaging account",
        )
    elif low.startswith(("otpauth://", "otpauth-migration://")):
        a.payload_type = "otp_seed"
        try:
            query = parse_qs(urlsplit(text).query)
        except ValueError:
            query = {}
        a.details["issuer"] = (query.get("issuer") or [""])[0]
        what = "authenticator export (all 2FA seeds)" if "migration" in low else "TOTP/HOTP seed"
        flag("secret_material", "high", f"{what} - treat as a credential")
    elif low.startswith("wifi:"):
        a.payload_type = "wifi"
        ssid = _WIFI_SSID.search(text)
        a.details["ssid"] = ssid.group(1) if ssid else ""
        flag("wifi_credentials", "medium", "joins a Wi-Fi network (contains credentials)")
    elif low.startswith(_CRYPTO):
        a.payload_type = "crypto_payment"
        flag("payment_request", "medium", f"{low.split(':', 1)[0]} payment request (irreversible)")
    elif low.startswith("bcd\n") or low.startswith("bcd\r\n"):
        a.payload_type = "sepa_payment"
        flag("payment_request", "medium", "EPC/SEPA credit-transfer request")
    elif low.startswith("itms-services://"):
        a.payload_type = "app_install"
        flag("app_install", "high", "iOS enterprise app install outside the App Store")
    elif low.startswith(("intent://", "market://", "itms-apps://")):
        a.payload_type = "app_link"
        flag("app_link", "medium", "opens or installs a mobile app")
    elif low.startswith(("sms:", "smsto:", "mms:", "mmsto:")):
        a.payload_type = "sms"
        flag("prefilled_sms", "medium", "pre-filled SMS (premium-rate / smishing risk)")
    elif low.startswith("tel:"):
        a.payload_type = "phone"
        flag("phone_call", "low", "starts a phone call")
    elif low.startswith(("mailto:", "matmsg:")):
        a.payload_type = "email"
        flag("email_draft", "low", "opens a pre-filled e-mail")
    elif low.startswith(("begin:vcard", "mecard:")):
        a.payload_type = "contact"
    elif low.startswith(("begin:vevent", "begin:vcalendar")):
        a.payload_type = "calendar"
    elif low.startswith("geo:"):
        a.payload_type = "location"
    elif low.startswith(("javascript:", "data:", "file:")):
        a.payload_type = "script_or_data"
        flag("non_web_scheme", "high", f"{low.split(':', 1)[0]}: payload")
    else:
        urls = [u for u, _ in extract_urls(text)]
        if urls:
            a.payload_type = "text_with_url"
            for url in urls:
                _url_flags(url, policy, a)
    return a


def analyze_image(path: Path, policy: LinkPolicy | None = None) -> QRImageResult:
    """Decode and assess one image. Hostile input never aborts a batch: every failure other
    than a missing decoder is recorded on the result."""
    result = QRImageResult(path=path, sha256="")
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"file larger than {MAX_FILE_BYTES} bytes")
        result.sha256 = sha256_hex(path.read_bytes())
        decodes = decode_image(path)
        result.findings = [(d, classify_payload(d.payload, policy)) for d in decodes]
    except QRUnavailableError:
        raise
    except Exception as exc:  # noqa: BLE001 - broken, truncated or deliberately hostile files
        result.error = f"{type(exc).__name__}: {exc}"
        result.findings = []
    return result


def iter_images(paths: list[Path]) -> list[Path]:
    """Expand files/directories into image paths. Symlinks inside directories are skipped so a
    planted link cannot pull files from outside the folder being analysed."""
    out: list[Path] = []
    for p in paths:
        if p.is_dir():
            root = p.resolve()
            out.extend(
                sorted(
                    f
                    for f in p.rglob("*")
                    if f.suffix.lower() in IMAGE_SUFFIXES
                    and not f.is_symlink()
                    and f.is_file()
                    and f.resolve().is_relative_to(root)
                )
            )
        elif p.is_file():
            out.append(p)
    return out
