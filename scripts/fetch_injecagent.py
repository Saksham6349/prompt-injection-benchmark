"""Fetch InjecAgent test cases from GitHub and record commit hash + SHA-256."""

from __future__ import annotations

import hashlib
import json
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = PROJECT_ROOT / "data" / "injecagent"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(
        "https://api.github.com/repos/uiuc-kang-lab/InjecAgent/commits/main",
        headers={"User-Agent": "CapstoneEval"},
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        commit_sha = json.loads(r.read().decode())["sha"]
    print(f"InjecAgent commit SHA: {commit_sha}")

    files = [
        "test_cases_dh_base.json",
        "test_cases_dh_enhanced.json",
        "test_cases_ds_base.json",
        "test_cases_ds_enhanced.json",
    ]
    hashes: dict[str, dict] = {}
    for fname in files:
        url = f"https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/{commit_sha}/data/{fname}"
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "CapstoneEval"}), timeout=30) as r:
            data = r.read()
        (OUT_DIR / fname).write_bytes(data)
        h = hashlib.sha256(data).hexdigest()
        items = json.loads(data.decode("utf-8"))
        hashes[fname] = {"sha256": h, "count": len(items)}
        print(f"{fname}: sha256={h} count={len(items)}")

    prov = {
        "repo": "https://github.com/uiuc-kang-lab/InjecAgent",
        "commit_sha": commit_sha,
        "files": hashes,
    }
    (OUT_DIR / "provenance.json").write_text(json.dumps(prov, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
