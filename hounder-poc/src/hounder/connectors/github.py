"""Public GitHub repository connector (official REST API).

Reference implementation of an *API* connector: optional credential read from an environment
variable named in the config (never the secret itself), explicit API version header, and
rate-limit awareness. One run yields a repository snapshot record plus recent releases.
"""

import base64
import json
import os
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from hounder.connectors._html import parse_iso_datetime
from hounder.connectors.base import Connector, register
from hounder.errors import ConfigError, ConnectorError
from hounder.models import CollectedItem, sha256_hex
from hounder.network import FetchResult

REPO_URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


class GitHubOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token_env: str = "HOUNDER_GITHUB_TOKEN"  # noqa: S105 - env var *name*; unset = anonymous
    include_readme: bool = True
    max_releases: int = Field(10, ge=0, le=100)
    api_base: str = "https://api.github.com"


@register
class GitHubRepoConnector(Connector):
    name = "github"
    description = "Public GitHub repository metadata, README and releases via the REST API"
    Options = GitHubOptions

    def validate_source(self) -> None:
        match = REPO_URL.match(self.source.url)
        if not match:
            raise ConfigError(
                f"source {self.source.name!r}: url must look like https://github.com/OWNER/REPO"
            )
        self.owner, self.repo = match.group(1), match.group(2)

    @property
    def opts(self) -> GitHubOptions:
        assert isinstance(self.options, GitHubOptions)
        return self.options

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        token = os.environ.get(self.opts.token_env, "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _api(self, path: str, *, allow_404: bool = False) -> tuple[Any, FetchResult] | None:
        url = f"{self.opts.api_base.rstrip('/')}{path}"
        # robots.txt governs crawlers; API use is governed by GitHub's API terms + rate limits.
        result = self.session.get(url, headers=self._headers(), check_robots=False)
        remaining = result.headers.get("x-ratelimit-remaining")
        if result.status_code in (403, 429) and remaining == "0":
            reset = result.headers.get("x-ratelimit-reset", "")
            when = datetime.fromtimestamp(int(reset), UTC).isoformat() if reset.isdigit() else "?"
            raise ConnectorError(
                f"GitHub rate limit exhausted until {when}; set ${self.opts.token_env}"
            )
        if result.status_code == 404 and allow_404:
            return None
        if result.status_code >= 400:
            raise ConnectorError(f"GitHub API {path} returned HTTP {result.status_code}")
        try:
            return json.loads(result.content), result
        except json.JSONDecodeError as exc:
            raise ConnectorError(f"GitHub API {path} returned invalid JSON") from exc

    def collect(self) -> Iterator[CollectedItem]:
        opts = self.opts
        base = f"/repos/{self.owner}/{self.repo}"
        fetched = self._api(base)
        assert fetched is not None
        repo, repo_result = fetched

        readme_text = ""
        if opts.include_readme:
            readme = self._api(f"{base}/readme", allow_404=True)
            if readme is not None and readme[0].get("encoding") == "base64":
                raw = base64.b64decode(readme[0].get("content", ""))
                readme_text = raw.decode("utf-8", errors="replace")

        license_info = repo.get("license") or {}
        yield self.item(
            source_url=repo_result.url,
            item_url=repo.get("html_url"),
            title=repo.get("full_name"),
            author=(repo.get("owner") or {}).get("login"),
            content_text="\n\n".join(p for p in (repo.get("description") or "", readme_text) if p),
            published_at=parse_iso_datetime(repo.get("pushed_at")),
            retrieval_sha256=sha256_hex(repo_result.content),
            metadata={
                # a new snapshot record whenever the repository is pushed to
                "guid": f"github:repo:{repo.get('id')}@{repo.get('pushed_at')}",
                "kind": "repository",
                "tags": repo.get("topics") or [],
                "raw_links": [u for u in (repo.get("homepage"), repo.get("html_url")) if u],
                "stars": repo.get("stargazers_count"),
                "forks": repo.get("forks_count"),
                "open_issues": repo.get("open_issues_count"),
                "language": repo.get("language"),
                "license": license_info.get("spdx_id"),
                "default_branch": repo.get("default_branch"),
                "created_at": repo.get("created_at"),
                "archived": repo.get("archived"),
                "is_fork": repo.get("fork"),
            },
        )

        if opts.max_releases == 0:
            return
        fetched = self._api(f"{base}/releases?per_page={opts.max_releases}")
        assert fetched is not None
        releases, rel_result = fetched
        digest = sha256_hex(rel_result.content)
        for rel in releases[: opts.max_releases]:
            assets = [
                {"name": a.get("name"), "size": a.get("size"), "url": a.get("browser_download_url")}
                for a in rel.get("assets", [])
            ]
            yield self.item(
                source_url=rel_result.url,
                item_url=rel.get("html_url"),
                title=f"{repo.get('full_name')} {rel.get('tag_name')}: {rel.get('name') or ''}".strip(),
                author=(rel.get("author") or {}).get("login"),
                content_text=rel.get("body") or "",
                published_at=parse_iso_datetime(rel.get("published_at")),
                retrieval_sha256=digest,
                metadata={
                    "guid": f"github:release:{rel.get('id')}",
                    "kind": "release",
                    "tag": rel.get("tag_name"),
                    "prerelease": rel.get("prerelease"),
                    "assets": assets,
                    "raw_links": [a["url"] for a in assets if a["url"]],
                },
            )
