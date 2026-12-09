from pathlib import Path

import pytest

from hounder.config import load_config, redact_url
from hounder.errors import ConfigError


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "hounder.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_without_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("HOUNDER_CONFIG", raising=False)
    cfg = load_config(None, env={})
    assert cfg.config_path is None
    assert cfg.network.verify_tls is True
    assert cfg.network.respect_robots_txt is True
    assert cfg.general.data_dir == (tmp_path / "data").resolve()


def test_env_interpolation_and_relative_paths(tmp_path):
    path = write(
        tmp_path,
        '[general]\ndata_dir = "${DATA:-store}"\n[network]\nproxy = "${PROXY}"\n',
    )
    cfg = load_config(path, env={"PROXY": "socks5h://user:pw@127.0.0.1:9050"})
    assert cfg.network.proxy == "socks5h://user:pw@127.0.0.1:9050"
    assert cfg.general.data_dir == (tmp_path / "store").resolve()
    assert cfg.general.resolved_database_url().endswith("/store/hounder.db")


def test_missing_env_var_is_an_error(tmp_path):
    path = write(tmp_path, '[network]\nproxy = "${NOT_SET_ANYWHERE}"\n')
    with pytest.raises(ConfigError, match="NOT_SET_ANYWHERE"):
        load_config(path, env={})


@pytest.mark.parametrize(
    "snippet",
    [
        '[network]\nproxy = "http://bob:hunter2@proxy.example:3128"',
        '[general]\ndatabase_url = "postgresql://u:secret@db/hounder"',
        '[[sources]]\nname = "x"\nconnector = "github"\n[sources.options]\napi_token = "ghp_abc"',
        '[[sources]]\nname = "x"\nconnector = "rss"\n[sources.options]\npassword = "pw"',
    ],
)
def test_inline_secrets_are_rejected(tmp_path, snippet):
    with pytest.raises(ConfigError, match="never commit secrets"):
        load_config(write(tmp_path, snippet), env={})


def test_secret_via_env_and_env_var_names_are_fine(tmp_path):
    path = write(
        tmp_path,
        '[[sources]]\nname = "gh"\nconnector = "github"\nurl = "https://github.com/a/b"\n'
        '[sources.options]\ntoken_env = "HOUNDER_GITHUB_TOKEN"\napi_token = "${TOKEN:-}"\n',
    )
    cfg = load_config(path, env={})
    assert cfg.sources[0].options["token_env"] == "HOUNDER_GITHUB_TOKEN"


@pytest.mark.parametrize(
    ("snippet", "message"),
    [
        ('[network]\nproxy = "ftp://proxy:21"', "unsupported proxy scheme"),
        ("[network]\nverify_tls = true\nbogus = 1", "bogus"),
        (
            '[[sources]]\nname = "a"\nconnector = "rss"\n[[sources]]\nname = "a"\nconnector = "rss"',
            "duplicate",
        ),
        ('[[sources]]\nname = "bad name!"\nconnector = "rss"', "sources.0.name"),
        ("not = [valid", "invalid TOML"),
    ],
)
def test_validation_errors_are_readable(tmp_path, snippet, message):
    with pytest.raises(ConfigError, match=message):
        load_config(write(tmp_path, snippet), env={})


def test_explicit_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.toml", env={})


def test_redact_url():
    assert redact_url("socks5h://u:p@10.0.0.1:1080") == "socks5h://***@10.0.0.1:1080"
    assert redact_url("https://example.com/a@b") == "https://example.com/a@b"
    assert redact_url("") == ""
    assert "p@ss" not in redact_url("http://u:p@ss@[bad/")


def test_example_config_loads(tmp_path):
    example = Path(__file__).resolve().parents[1] / "hounder.example.toml"
    cfg = load_config(example, env={})
    assert {s.name for s in cfg.sources} >= {"cisa-advisories", "hounder-repo"}
    assert cfg.network.proxy == ""
