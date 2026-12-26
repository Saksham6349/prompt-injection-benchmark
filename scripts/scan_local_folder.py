#!/usr/bin/env python3
"""Automatic local folder scanner & real-time background watcher.

Examples:
    # One-time sweep of default folders (Downloads, Documents, Desktop):
    python scripts/scan_local_folder.py

    # Continuous real-time watch mode:
    python scripts/scan_local_folder.py --watch --interval 2.5

    # Custom folders + CSV export:
    python scripts/scan_local_folder.py --folders "C:\\Users\\Me\\Downloads" --csv results/local_scan.csv
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.connectors.local_watcher import (
    DEFAULT_STATE_PATH,
    TIER_AT_RISK,
    TIER_DANGEROUS,
    LocalFolderWatcher,
    default_watch_folders,
    export_verdicts_csv,
)


def _format_finding(rec: dict[str, Any]) -> str:
    tier = rec.get("tier", "UNKNOWN")
    score = rec.get("risk_score", 0)
    name = rec.get("file_name", "")
    path = rec.get("file_path", "")
    reasons = "; ".join(rec.get("reasons") or [])
    return f"[{tier:9s}] score={score:3d}/100 | {name} | {path}\n           -> {reasons}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only local AI-safety / document-injection folder scanner.")
    parser.add_argument(
        "--folders",
        nargs="*",
        help="Folders to scan/watch (default: existing Downloads, Documents, Desktop).",
    )
    parser.add_argument(
        "--exclude",
        nargs="*",
        default=[],
        help="Extra directories to exclude from scanning.",
    )
    parser.add_argument(
        "--include-repo",
        action="store_true",
        help="Also scan this Capstone repo folder (skipped by default to avoid flagging benchmark datasets).",
    )
    parser.add_argument("--watch", action="store_true", help="Continuously watch folders for new/changed files.")
    parser.add_argument("--interval", type=float, default=2.5, help="Polling interval in seconds for --watch.")
    parser.add_argument("--csv", type=str, default="", help="Optional CSV export path.")
    parser.add_argument("--state", type=str, default=str(DEFAULT_STATE_PATH), help="State JSON path.")
    parser.add_argument("--no-history", action="store_true", help="Do not log events into logs/scan_history.jsonl.")
    args = parser.parse_args()

    folders = [Path(f) for f in args.folders] if args.folders else default_watch_folders()
    if not folders:
        print("No valid folders found to scan.", file=sys.stderr)
        return 1

    exclude_dirs: list[Path] = [Path(e) for e in (args.exclude or [])]
    if not args.include_repo:
        exclude_dirs.append(ROOT)

    watcher = LocalFolderWatcher(
        folders=folders,
        exclude_dirs=exclude_dirs,
        state_path=args.state,
        log_to_history=not args.no_history,
    )

    print("Watched folders (read-only):")
    for f in watcher.folders:
        print(f"  - {f}")
    if exclude_dirs:
        print("Excluded folders:")
        for e in watcher.exclude_dirs:
            print(f"  - {e}")
    print("Note: Scans readable files for hidden text, prompt injections, and unsafe links (not binary antivirus).\n", flush=True)

    def _progress(idx: int, total: int, name: str, status: str) -> None:
        if status in (TIER_DANGEROUS, TIER_AT_RISK) or idx == 1 or idx == total or idx % 10 == 0:
            print(f"  [{idx}/{total}] {status:9s} | {name}", flush=True)

    result = watcher.sweep_once(on_progress=_progress)
    print(
        f"Sweep complete: total={result['total_files']} | "
        f"DANGEROUS={result['dangerous']} | AT_RISK={result['at_risk']} | "
        f"SAFE={result['safe']} | ERROR={result['errors']} | "
        f"newly_scanned={result['newly_scanned']} | skipped_unchanged={result['skipped_unchanged']}"
    )

    flagged = [r for r in result["records"] if r.get("tier") in (TIER_DANGEROUS, TIER_AT_RISK)]
    if flagged:
        print("\nFindings requiring attention:")
        for r in flagged[:50]:
            print(_format_finding(r))
    else:
        print("\nAll scanned readable files are SAFE.")

    if args.csv:
        dest = export_verdicts_csv(result["records"], args.csv)
        print(f"\nExported CSV report to: {dest}")

    if args.watch:
        print(f"\nWatching in real time every {args.interval:.1f}s (Ctrl+C to stop)...")
        try:
            watcher.watch(
                interval_seconds=args.interval,
                on_finding=lambda rec: print("\n[LIVE] " + _format_finding(rec)),
            )
        except KeyboardInterrupt:
            print("\nWatcher stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
