"""Read-only public GitHub Issue / PR scanner (protects AI coding agents).

Uses the public GitHub REST API (no token required for public repos; optional
GITHUB_TOKEN env variable is never printed or logged).
"""

from __future__ import annotations

import os
import re
from typing import Any

import httpx

_REPO_RE = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$")


def parse_issues_payload(items: list[dict[str, Any]], repo: str) -> list[dict[str, Any]]:
    """Normalize raw GitHub REST API issue/PR dicts for Guard scanning."""
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        is_pr = "pull_request" in item
        number = item.get("number", 0)
        title = str(item.get("title", "")).strip()
        body = str(item.get("body") or "").strip()
        user = (item.get("user") or {}).get("login", "unknown")
        out.append(
            {
                "id": f"gh-{number}",
                "kind": "PR" if is_pr else "Issue",
                "repo": repo,
                "author": str(user),
                "title": title,
                "body": f"{title}\n\n{body}".strip(),
                "url": str(item.get("html_url", "")),
            }
        )
    return out


def fetch_github_issues(repo: str, *, limit: int = 10, timeout_s: float = 10.0) -> list[dict[str, Any]]:
    """Fetch latest open issues & PRs from a public GitHub repo (read-only)."""
    clean = str(repo or "").strip().strip("/")
    if clean.startswith("https://github.com/"):
        clean = clean[len("https://github.com/") :].strip("/")
    if not _REPO_RE.match(clean):
        raise ValueError("Repo must be in 'owner/repo' format (e.g., 'psf/requests').")

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "PromptInjectionDefenseGuard/1.0",
    }
    tok = os.getenv("GITHUB_TOKEN", "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    url = f"https://api.github.com/repos/{clean}/issues"
    resp = httpx.get(url, params={"state": "open", "per_page": min(max(1, limit), 30)}, headers=headers, timeout=timeout_s)
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, list):
        return []
    return parse_issues_payload(data, clean)
