"""Configuration: TOML file -> validated pydantic models.

House rules enforced here:

* Secrets never live in the config file. Any value may reference an environment variable as
  ``${VAR}`` or ``${VAR:-default}``. A literal URL with an embedded password, or a literal value
  under a secret-looking key (token, password, api_key...), is rejected at load time.
* Discovery order: ``--config PATH`` > ``$HOUNDER_CONFIG`` > ``./hounder.toml`` > built-in defaults.
* Relative paths are resolved against the directory of the config file (or the CWD for defaults).
"""

import os
import re
import tomllib
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from hounder import PROJECT_URL, __version__
from hounder.errors import ConfigError
from hounder.models import ENTITY_KINDS, EntityKind

ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
SECRET_KEY_PARTS = frozenset(
    "password passwd pwd secret token apikey cookie credential credentials passphrase "
    "bearer authorization".split()
)
SECRET_KEY_SUBSTRINGS = ("api_key", "private_key", "access_key", "client_secret", "secret_key")
PROXY_SCHEMES = ("http", "https", "socks5", "socks5h")

DEFAULT_SUSPICIOUS_TLDS = [
    "zip",
    "mov",
    "top",
    "xyz",
    "click",
    "country",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "work",
    "support",
    "rest",
    "cam",
    "icu",
    "cyou",
    "sbs",
    "bond",
    "quest",
    "monster",
    "buzz",
]
DEFAULT_URL_SHORTENERS = [
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "t.ly",
    "tiny.cc",
    "s.id",
    "lnkd.in",
    "qrco.de",
    "bl.ink",
    "v.gd",
    "shorturl.com",
    "trib.al",
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class GeneralConfig(_Strict):
    data_dir: Path = Path("./data")
    database_url: str = ""  # empty -> sqlite:///<data_dir>/hounder.db
    log_file: Path | None = None
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    def resolved_database_url(self) -> str:
        return self.database_url or f"sqlite:///{self.data_dir / 'hounder.db'}"


class NetworkConfig(_Strict):
    proxy: str = ""
    verify_tls: bool = True
    ca_bundle: Path | None = None
    connect_timeout: float = Field(10.0, gt=0, le=120)
    read_timeout: float = Field(30.0, gt=0, le=600)
    total_timeout: float = Field(120.0, gt=0, le=3600)  # whole transfer, defeats slow-drip servers
    user_agent: str = f"Hounder/{__version__} (+{PROJECT_URL})"
    max_response_bytes: int = Field(10_000_000, gt=0)
    max_redirects: int = Field(5, ge=0, le=20)
    request_delay_seconds: float = Field(1.0, ge=0, le=60)
    respect_robots_txt: bool = True
    allow_private_addresses: bool = False  # refuse literal loopback/RFC1918/link-local targets
    test_url: str = "https://example.com/"

    @field_validator("proxy")
    @classmethod
    def _proxy_scheme(cls, value: str) -> str:
        if value and urlsplit(value).scheme.lower() not in PROXY_SCHEMES:
            raise ValueError(
                f"unsupported proxy scheme in {redact_url(value)!r}; use one of {PROXY_SCHEMES}"
            )
        return value


class AnalysisConfig(_Strict):
    entity_kinds: list[EntityKind] = Field(default_factory=lambda: list(ENTITY_KINDS))
    suspicious_tlds: list[str] = Field(default_factory=lambda: list(DEFAULT_SUSPICIOUS_TLDS))
    url_shorteners: list[str] = Field(default_factory=lambda: list(DEFAULT_URL_SHORTENERS))


class SourceConfig(_Strict):
    name: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,100}$")
    connector: str
    url: str = ""
    enabled: bool = True
    limit: int | None = Field(default=None, gt=0)
    options: dict[str, Any] = Field(default_factory=dict)


class HounderConfig(_Strict):
    general: GeneralConfig = Field(default_factory=GeneralConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    analysis: AnalysisConfig = Field(default_factory=AnalysisConfig)
    sources: list[SourceConfig] = Field(default_factory=list)
    config_path: Path | None = Field(default=None, exclude=True)

    @model_validator(mode="after")
    def _unique_source_names(self) -> "HounderConfig":
        names = [s.name for s in self.sources]
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            raise ValueError(f"duplicate source names: {', '.join(dupes)}")
        return self

    def source(self, name: str) -> SourceConfig:
        for src in self.sources:
            if src.name == name:
                return src
        known = ", ".join(s.name for s in self.sources) or "none configured"
        raise ConfigError(f"unknown source {name!r} (known: {known})")


# --------------------------------------------------------------------------------------
# helpers


SENSITIVE_QUERY_KEYS = (
    "token", "access_token", "refresh_token", "id_token", "auth", "apikey", "api_key", "key",
    "sig", "signature", "secret", "client_secret", "password", "passwd", "pwd", "session",
    "sessionid", "jwt", "x-amz-signature", "x-amz-credential", "x-amz-security-token",
    "x-goog-signature", "x-goog-credential",
)  # fmt: skip
_SENSITIVE_QUERY = re.compile(
    r"(?i)([?&;](?:" + "|".join(re.escape(k) for k in SENSITIVE_QUERY_KEYS) + r")=)([^&#;]*)"
)


def redact_url(url: str | None) -> str:
    """Strip credentials (userinfo, token-like query parameters) from a URL so it is safe to
    log, print, store or export. Never raises."""
    if not url:
        return url or ""
    out = _SENSITIVE_QUERY.sub(lambda m: m.group(1) + ("***" if m.group(2) else ""), url)
    if "@" not in out:
        return out
    try:
        parts = urlsplit(out)
        username, password, hostname, port = (
            parts.username,
            parts.password,
            parts.hostname,
            parts.port,
        )
    except ValueError:  # malformed (e.g. bad brackets/port): redact heuristically
        return re.sub(r"//[^/?#]*@", "//***@", out)
    if username is None and password is None:
        return out
    host = hostname or ""
    if port:
        host = f"{host}:{port}"
    return parts._replace(netloc=f"***@{host}").geturl()


_URL_IN_TEXT = re.compile(r"[a-z][a-z0-9+.-]{1,20}://[^\s'\"<>]+", re.IGNORECASE)


def redact_text(text: str) -> str:
    """Apply :func:`redact_url` to every URL inside free text (error messages, logs)."""
    return _URL_IN_TEXT.sub(lambda m: redact_url(m.group(0)), text)


def _walk(node: Any, path: str = "") -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            out.extend(_walk(value, f"{path}.{key}" if path else str(key)))
    elif isinstance(node, list):
        for idx, value in enumerate(node):
            out.extend(_walk(value, f"{path}[{idx}]"))
    else:
        out.append((path, node))
    return out


def _is_secret_key(leaf: str) -> bool:
    key = leaf.lower().replace("-", "_")
    if key.endswith("_env"):
        return False  # holds the *name* of an environment variable, which is fine
    parts = set(re.split(r"[_.]", key))
    return bool(parts & SECRET_KEY_PARTS) or any(h in key for h in SECRET_KEY_SUBSTRINGS)


def check_no_literal_secrets(raw: dict[str, Any]) -> None:
    """Refuse configs that would put credentials into a file that may get committed.

    Environment references are the sanctioned path, but a literal *default*
    (``${TOKEN:-ghp_...}``) or literal text around a reference
    (``http://alice:pw@${HOST}``) still counts as a secret in the file.
    """
    problems: list[str] = []
    for path, value in _walk(raw):
        if not isinstance(value, str) or not value:
            continue
        literal = ENV_REF.sub(lambda m: m.group(2) or "", value)  # what the file itself holds
        leaf = path.rsplit(".", 1)[-1]
        if _is_secret_key(leaf):
            if literal.strip():
                problems.append(f"{path}: literal secret value or default (use ${{ENV_VAR}})")
            continue
        if "://" not in literal:
            continue
        try:
            has_password = bool(urlsplit(literal).password)
        except ValueError:
            has_password = "@" in literal.split("://", 1)[1].split("/", 1)[0]
        if has_password:
            problems.append(f"{path}: URL contains a password (use ${{ENV_VAR}})")
        elif any(m.group(2) for m in _SENSITIVE_QUERY.finditer(literal)):
            problems.append(f"{path}: URL contains a token-like query parameter (use ${{ENV_VAR}})")
    if problems:
        raise ConfigError(
            "refusing to load config with inline secrets (house rule: never commit secrets):\n  "
            + "\n  ".join(problems)
        )


def interpolate_env(node: Any, env: dict[str, str] | None = None, path: str = "") -> Any:
    """Expand ${VAR} / ${VAR:-default} in every string of a parsed TOML document."""
    env = dict(os.environ) if env is None else env
    if isinstance(node, dict):
        return {k: interpolate_env(v, env, f"{path}.{k}" if path else k) for k, v in node.items()}
    if isinstance(node, list):
        return [interpolate_env(v, env, f"{path}[{i}]") for i, v in enumerate(node)]
    if not isinstance(node, str):
        return node

    def _sub(match: re.Match[str]) -> str:
        var, default = match.group(1), match.group(2)
        if var in env:
            return env[var]
        if default is not None:
            return default
        raise ConfigError(
            f"{path}: environment variable {var} is not set (use ${{{var}:-}} if optional)"
        )

    return ENV_REF.sub(_sub, node)


def _resolve_paths(cfg: HounderConfig, base: Path) -> None:
    gen = cfg.general
    if not gen.data_dir.is_absolute():
        gen.data_dir = (base / gen.data_dir).resolve()
    if gen.log_file is not None and not gen.log_file.is_absolute():
        gen.log_file = (base / gen.log_file).resolve()
    net = cfg.network
    if net.ca_bundle is not None and not net.ca_bundle.is_absolute():
        net.ca_bundle = (base / net.ca_bundle).resolve()
    prefix = "sqlite:///"
    db = gen.database_url
    if db.startswith(prefix) and not db.startswith(prefix + "/") and db != "sqlite:///:memory:":
        gen.database_url = prefix + str((base / db[len(prefix) :]).resolve())


def _format_validation_error(exc: ValidationError) -> str:
    lines = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"]) or "<root>"
        lines.append(f"{loc}: {err['msg']}")
    return "invalid configuration:\n  " + "\n  ".join(lines)


def find_config_path(explicit: Path | None) -> Path | None:
    if explicit is not None:
        if not explicit.is_file():
            raise ConfigError(f"config file not found: {explicit}")
        return explicit
    env_path = os.environ.get("HOUNDER_CONFIG")
    if env_path:
        p = Path(env_path)
        if not p.is_file():
            raise ConfigError(f"$HOUNDER_CONFIG points to a missing file: {p}")
        return p
    local = Path("hounder.toml")
    return local if local.is_file() else None


def load_config(explicit: Path | None = None, env: dict[str, str] | None = None) -> HounderConfig:
    path = find_config_path(explicit)
    raw: dict[str, Any] = {}
    if path is not None:
        try:
            raw = tomllib.loads(path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{path}: invalid TOML: {exc}") from exc
    check_no_literal_secrets(raw)
    data = interpolate_env(raw, env)
    try:
        cfg = HounderConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(_format_validation_error(exc)) from exc
    cfg.config_path = path.resolve() if path else None
    _resolve_paths(cfg, path.resolve().parent if path else Path.cwd())
    return cfg
