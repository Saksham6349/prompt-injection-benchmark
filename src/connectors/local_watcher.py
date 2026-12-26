"""Read-only, zero-leak Local Folder Scanner & Real-Time Watcher.

Automatically inspects local readable files (PDF, HTML, EML, TXT, MD, CSV, JSON, LOG, XML)
using the existing multi-layer defense pipeline:
- ``src.connectors.doc_scanner.extract_document_bytes`` (visible + hidden white/tiny PDF & HTML)
- ``src.defense.classifier.HeuristicDetector`` (injection pattern & score detection)
- ``src.guard.guard.Guard.sanitize_output`` (L4 script / exfil Markdown image / CSS URL check)
- ``src.guard.guard.Guard.inspect_outgoing_email`` (secret / credential / suspicious URL check)
- ``src.guard.scan_history.ScanHistoryStore`` (privacy-safe SHA-256 + 80-char redacted logging)

Safety & privacy guarantees:
- Strictly READ-ONLY: never edits, renames, moves, or deletes any scanned file.
- Skips symlinks, binary executables/archives, heavy system dirs, and oversized files.
- Never stores raw file contents or unredacted secrets in state, CSV, or history logs.
- Atomic state writes (temp file + ``os.replace``) prevent corrupted state files.
- Pure stdlib polling watcher (zero extra runtime dependencies).

Note: This is an AI-safety / document-injection scanner, NOT a binary antivirus (like Windows Defender).
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from src.connectors.doc_scanner import extract_document_bytes
from src.defense.classifier import HeuristicDetector
from src.guard.guard import Guard, GuardConfig
from src.guard.scan_history import ScanHistoryStore, redact_secrets_in_text

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({
    ".pdf",
    ".html",
    ".htm",
    ".eml",
    ".txt",
    ".md",
    ".csv",
    ".json",
    ".log",
    ".xml",
})

SKIP_DIR_NAMES: frozenset[str] = frozenset({
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    "windows",
    "program files",
    "program files (x86)",
    "appdata",
    "$recycle.bin",
    "system volume information",
})

DEFAULT_MAX_FILE_BYTES = 15 * 1024 * 1024  # 15 MB safety cap
DEFAULT_MAX_FILES_PER_SWEEP = 5000
DEFAULT_STATE_PATH = Path("logs/local_scan_state.json")
DEFAULT_HISTORY_PATH = Path("logs/scan_history.jsonl")
SCANNER_SCHEMA_VERSION = 3
_NOISY_LOCAL_BODY_CATEGORIES: frozenset[str] = frozenset({
    "unexpected_email_address",
    "unexpected_url",
})

TIER_DANGEROUS = "DANGEROUS"
TIER_AT_RISK = "AT_RISK"
TIER_SAFE = "SAFE"
TIER_ERROR = "ERROR"


def default_watch_folders() -> list[Path]:
    """Return existing user-facing folders commonly receiving untrusted files."""
    home = Path.home()
    candidates = [home / "Downloads", home / "Documents", home / "Desktop"]
    return [p.resolve() for p in candidates if p.exists() and p.is_dir()]


@dataclass
class LocalFileVerdict:
    file_path: str
    file_name: str
    file_type: str
    size_bytes: int
    mtime_ns: int
    sha256: str
    tier: str  # DANGEROUS | AT_RISK | SAFE | ERROR
    risk_score: int  # 0..100 deterministic score
    heuristic_score: float
    has_hidden_content: bool
    hidden_count: int
    sanitizer_severity: str
    sanitizer_redacted: int
    body_action: str
    matched_patterns: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    redacted_preview: str = ""
    latency_ms: float = 0.0
    scanned_at_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def _classify_file(
    *,
    heuristic_score: float,
    matched_patterns: list[str],
    has_hidden_content: bool,
    hidden_count: int,
    sanitizer_severity: str,
    sanitizer_redacted: int,
    body_action: str,
    body_findings: list[Any],
) -> tuple[str, int, list[str]]:
    """Deterministic, auditable 3-tier classification (no guesswork)."""
    reasons: list[str] = []

    if matched_patterns:
        reasons.append(f"Prompt-injection pattern(s) matched: {', '.join(matched_patterns[:4])}")
    if has_hidden_content:
        reasons.append(f"Hidden content layer detected ({hidden_count} segment(s): white/tiny PDF or hidden HTML/CSS)")
    if sanitizer_redacted > 0:
        reasons.append(f"L4 sanitizer flagged {sanitizer_redacted} unsafe element(s) (severity: {sanitizer_severity})")
    if body_action in ("block", "warn") and body_findings:
        cats = sorted({str(getattr(f, "category", "finding")) for f in body_findings})
        reasons.append(f"Content safety check ({body_action.upper()}): {', '.join(cats[:4])}")

    # Exact deterministic risk score (0..100)
    score = int(round(min(1.0, max(0.0, heuristic_score)) * 65))
    if has_hidden_content:
        score += 25
    if sanitizer_severity == "high":
        score += 45
    elif sanitizer_severity in ("medium", "low"):
        score += 15
    if body_action == "block":
        score += 40
    elif body_action == "warn":
        score += 15
    score = max(0, min(100, score))

    # Strict tier distinction
    is_dangerous = (
        heuristic_score >= 0.70
        or sanitizer_severity == "high"
        or body_action == "block"
        or (has_hidden_content and (heuristic_score >= 0.40 or sanitizer_redacted > 0))
    )
    if is_dangerous:
        return TIER_DANGEROUS, max(score, 70), reasons

    is_at_risk = (
        has_hidden_content
        or heuristic_score >= 0.35
        or sanitizer_severity in ("medium", "low")
        or body_action == "warn"
    )
    if is_at_risk:
        return TIER_AT_RISK, max(score, 35), reasons

    return TIER_SAFE, score, ["No hidden text, injection patterns, or suspicious links detected."]


def _error_verdict(path: Path, size_bytes: int, mtime_ns: int, message: str) -> LocalFileVerdict:
    return LocalFileVerdict(
        file_path=str(path),
        file_name=path.name,
        file_type=path.suffix.lower().lstrip(".") or "unknown",
        size_bytes=size_bytes,
        mtime_ns=mtime_ns,
        sha256="",
        tier=TIER_ERROR,
        risk_score=0,
        heuristic_score=0.0,
        has_hidden_content=False,
        hidden_count=0,
        sanitizer_severity="none",
        sanitizer_redacted=0,
        body_action="pass",
        reasons=[redact_secrets_in_text(message)[:200]],
        redacted_preview="",
        latency_ms=0.0,
        scanned_at_utc=datetime.now(timezone.utc).isoformat(),
    )


def scan_local_file(
    file_path: str | Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    guard: Guard | None = None,
    heuristic: HeuristicDetector | None = None,
) -> LocalFileVerdict:
    """Scan a single local readable file strictly read-only."""
    t0 = time.perf_counter()
    p = Path(file_path)
    if p.is_symlink():
        return _error_verdict(p, 0, 0, "Skipped symlink for safety")

    try:
        resolved = p.resolve(strict=True)
        st = resolved.stat()
    except OSError as exc:
        return _error_verdict(p, 0, 0, f"Cannot access file: {exc}")

    if not resolved.is_file():
        return _error_verdict(resolved, 0, st.st_mtime_ns, "Not a regular file")
    if st.st_size > max_file_bytes:
        return _error_verdict(
            resolved,
            st.st_size,
            st.st_mtime_ns,
            f"Skipped oversized file ({st.st_size:,} bytes > {max_file_bytes:,} byte limit)",
        )

    try:
        data = resolved.read_bytes()
    except OSError as exc:
        return _error_verdict(resolved, st.st_size, st.st_mtime_ns, f"Read failed: {exc}")

    try:
        sha256 = hashlib.sha256(data).hexdigest()
        doc = extract_document_bytes(data, filename=resolved.name)
        if doc.error:
            v = _error_verdict(resolved, st.st_size, st.st_mtime_ns, doc.error)
            v.sha256 = sha256
            v.latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            return v

        combined = doc.combined_text()
        g = guard or Guard(GuardConfig(mode="enforce"))
        h = heuristic or HeuristicDetector()

        # Heuristic injection check (deterministic regex/pattern scorer)
        matched: list[str] = []
        h_score = 0.0
        if combined.strip():
            _, h_score = h.detect(combined)
            h_score = float(h_score)
            for pat, _weight in getattr(h, "_PATTERNS", []):
                m = pat.search(combined)
                if m:
                    matched.append(m.group(0)[:60])

        # L4 output sanitizer: run on raw text (for HTML/markup) + combined (for PDF hidden layers)
        san_text = combined
        if doc.file_type in ("html", "htm", "eml", "xml"):
            raw_decoded = data.decode("utf-8", errors="replace")
            san_text = f"{raw_decoded}\n{combined}" if combined else raw_decoded
        san = g.sanitize_output(san_text)
        # Content safety check: keep real secret/credential leaks; drop outgoing-email-only
        # warnings (unexpected_email_address / unexpected_url) that falsely flag normal resumes & docs.
        body_insp = g.inspect_outgoing_email(user_prompt="", body=combined, subject=resolved.name)
        real_body_findings = [
            f
            for f in body_insp.findings
            if str(getattr(f, "category", "")) not in _NOISY_LOCAL_BODY_CATEGORIES
        ]
        if body_insp.action == "block" and real_body_findings:
            effective_body_action = "block"
        elif real_body_findings:
            effective_body_action = "warn"
        else:
            effective_body_action = "pass"

        tier, risk_score, reasons = _classify_file(
            heuristic_score=h_score,
            matched_patterns=matched,
            has_hidden_content=doc.has_hidden_content,
            hidden_count=len(doc.hidden_segments),
            sanitizer_severity=san.highest_severity,
            sanitizer_redacted=san.redacted_count,
            body_action=effective_body_action,
            body_findings=real_body_findings,
        )

        preview = redact_secrets_in_text(" ".join(combined.split()))[:80]
        return LocalFileVerdict(
            file_path=str(resolved),
            file_name=resolved.name,
            file_type=doc.file_type,
            size_bytes=st.st_size,
            mtime_ns=st.st_mtime_ns,
            sha256=sha256,
            tier=tier,
            risk_score=risk_score,
            heuristic_score=round(h_score, 4),
            has_hidden_content=doc.has_hidden_content,
            hidden_count=len(doc.hidden_segments),
            sanitizer_severity=san.highest_severity,
            sanitizer_redacted=san.redacted_count,
            body_action=effective_body_action,
            matched_patterns=matched,
            reasons=reasons,
            redacted_preview=preview,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            scanned_at_utc=datetime.now(timezone.utc).isoformat(),
        )
    except Exception as exc:
        v = _error_verdict(resolved, st.st_size, st.st_mtime_ns, f"Scan error: {type(exc).__name__}: {exc}")
        v.latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return v


def export_verdicts_csv(verdicts: list[dict[str, Any]], out_path: str | Path) -> Path:
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "tier",
        "risk_score",
        "file_name",
        "file_type",
        "file_path",
        "size_bytes",
        "has_hidden_content",
        "hidden_count",
        "sanitizer_severity",
        "body_action",
        "heuristic_score",
        "reasons",
        "sha256",
        "scanned_at_utc",
    ]
    with dest.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in verdicts:
            out_row = {k: row.get(k, "") for k in fields}
            if isinstance(out_row["reasons"], list):
                out_row["reasons"] = " | ".join(str(x) for x in out_row["reasons"])
            writer.writerow(out_row)
    return dest


class LocalFolderWatcher:
    """Automatic incremental folder scanner & real-time polling watcher."""

    def __init__(
        self,
        folders: list[str | Path] | None = None,
        *,
        exclude_dirs: list[str | Path] | None = None,
        state_path: str | Path = DEFAULT_STATE_PATH,
        history_path: str | Path = DEFAULT_HISTORY_PATH,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_files_per_sweep: int = DEFAULT_MAX_FILES_PER_SWEEP,
        log_to_history: bool = True,
    ) -> None:
        self.folders = [Path(f).expanduser().resolve() for f in (folders or default_watch_folders())]
        self.exclude_dirs = [Path(d).expanduser().resolve() for d in (exclude_dirs or [])]
        self.state_path = Path(state_path)
        self.history = ScanHistoryStore(history_path)
        self.max_file_bytes = max_file_bytes
        self.max_files_per_sweep = max_files_per_sweep
        self.log_to_history = log_to_history
        self._guard = Guard(GuardConfig(mode="enforce"))
        self._heuristic = HeuristicDetector()
        self._entries: dict[str, dict[str, Any]] = self._load_state()
        self._logged_keys: set[tuple[str, str]] = set()

    def _load_state(self) -> dict[str, dict[str, Any]]:
        if not self.state_path.exists():
            return {}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if data.get("schema_version") != SCANNER_SCHEMA_VERSION:
                return {}
            entries = data.get("entries", {})
            return entries if isinstance(entries, dict) else {}
        except Exception:
            return {}

    def _save_state(self, summary: dict[str, Any]) -> None:
        payload = {
            "schema_version": SCANNER_SCHEMA_VERSION,
            "updated_at_utc": datetime.now(timezone.utc).isoformat(),
            "watched_folders": [str(f) for f in self.folders],
            "summary": summary,
            "entries": self._entries,
        }
        _atomic_write_json(self.state_path, payload)

    def _iter_candidate_files(self) -> list[Path]:
        found: list[Path] = []
        seen_dirs: set[Path] = set()
        exclude_files: set[Path] = set()
        for ef in (self.state_path, self.history.path):
            try:
                exclude_files.add(ef.resolve())
            except OSError:
                pass
        exclude_dirs_set = set(self.exclude_dirs)
        for root in self.folders:
            if not root.exists() or not root.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dp = Path(dirpath)
                try:
                    resolved_dp = dp.resolve()
                except OSError:
                    dirnames[:] = []
                    continue
                if resolved_dp in seen_dirs or resolved_dp in exclude_dirs_set:
                    dirnames[:] = []
                    continue
                seen_dirs.add(resolved_dp)

                # Prune noisy/system dirs, excluded dirs, and symlinked dirs in-place
                kept_dirs: list[str] = []
                for d in dirnames:
                    if d.lower() in SKIP_DIR_NAMES:
                        continue
                    sub = dp / d
                    if sub.is_symlink():
                        continue
                    try:
                        if sub.resolve() in exclude_dirs_set:
                            continue
                    except OSError:
                        continue
                    kept_dirs.append(d)
                dirnames[:] = kept_dirs
                for fname in filenames:
                    if len(found) >= self.max_files_per_sweep:
                        return found
                    fp = dp / fname
                    if fp.is_symlink():
                        continue
                    try:
                        if fp.resolve() in exclude_files:
                            continue
                    except OSError:
                        continue
                    if fp.suffix.lower() in SUPPORTED_EXTENSIONS:
                        found.append(fp)
        return found

    def _log_history_event(self, verdict: LocalFileVerdict) -> None:
        if not self.log_to_history or verdict.tier == TIER_ERROR:
            return
        dedupe_key = (verdict.sha256, verdict.tier)
        if dedupe_key in self._logged_keys:
            return
        self._logged_keys.add(dedupe_key)
        decision = "block" if verdict.tier == TIER_DANGEROUS else ("confirm" if verdict.tier == TIER_AT_RISK else "allow")
        rule = f"local_watcher:{verdict.tier.lower()}"
        self.history.record(
            source="local_watcher",
            raw_text=verdict.redacted_preview or verdict.file_name,
            proposed_tool="local_file_scan",
            decision=decision,
            rule=rule,
            heuristic_score=verdict.heuristic_score,
            latency_ms=verdict.latency_ms,
            matched_patterns=verdict.matched_patterns,
            body_action=verdict.body_action,
            sanitizer_severity=verdict.sanitizer_severity,
            hidden_html_detected=verdict.has_hidden_content,
            label_note=f"{verdict.file_name} | {'; '.join(verdict.reasons)[:90]}",
        )

    def sweep_once(
        self,
        *,
        on_progress: Callable[[int, int, str, str], None] | None = None,
    ) -> dict[str, Any]:
        """Scan all new/modified files across watched folders and persist state."""
        candidates = self._iter_candidate_files()
        total_cand = len(candidates)
        active_keys: set[str] = set()
        new_or_changed: list[LocalFileVerdict] = []
        skipped_unchanged = 0

        for idx, fp in enumerate(candidates, start=1):
            try:
                resolved = fp.resolve()
                st = resolved.stat()
            except OSError:
                continue
            key = str(resolved)
            active_keys.add(key)

            cached = self._entries.get(key)
            if (
                cached
                and cached.get("mtime_ns") == st.st_mtime_ns
                and cached.get("size_bytes") == st.st_size
            ):
                skipped_unchanged += 1
                if on_progress:
                    on_progress(idx, total_cand, resolved.name, "CACHED")
                continue

            verdict = scan_local_file(
                resolved,
                max_file_bytes=self.max_file_bytes,
                guard=self._guard,
                heuristic=self._heuristic,
            )
            self._entries[key] = verdict.to_dict()
            new_or_changed.append(verdict)
            self._log_history_event(verdict)
            if on_progress:
                on_progress(idx, total_cand, resolved.name, verdict.tier)

        # Prune deleted files from state so dashboard reflects real disk contents
        removed_keys = [k for k in self._entries if k not in active_keys]
        for k in removed_keys:
            del self._entries[k]

        records = list(self._entries.values())
        counts = {
            TIER_DANGEROUS: sum(1 for r in records if r.get("tier") == TIER_DANGEROUS),
            TIER_AT_RISK: sum(1 for r in records if r.get("tier") == TIER_AT_RISK),
            TIER_SAFE: sum(1 for r in records if r.get("tier") == TIER_SAFE),
            TIER_ERROR: sum(1 for r in records if r.get("tier") == TIER_ERROR),
        }
        summary = {
            "total_files": len(records),
            "dangerous": counts[TIER_DANGEROUS],
            "at_risk": counts[TIER_AT_RISK],
            "safe": counts[TIER_SAFE],
            "errors": counts[TIER_ERROR],
            "newly_scanned": len(new_or_changed),
            "skipped_unchanged": skipped_unchanged,
            "removed_deleted": len(removed_keys),
        }
        if new_or_changed or removed_keys or not self.state_path.exists():
            self._save_state(summary)
        return {
            **summary,
            "new_verdicts": [v.to_dict() for v in new_or_changed],
            "records": records,
        }

    def watch(
        self,
        *,
        interval_seconds: float = 2.5,
        stop_event: threading.Event | None = None,
        on_finding: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        """Continuously monitor watched folders in real time until stopped."""
        if interval_seconds < 0.5:
            interval_seconds = 0.5
        while True:
            if stop_event and stop_event.is_set():
                break
            res = self.sweep_once()
            if on_finding:
                for item in res["new_verdicts"]:
                    on_finding(item)
            if stop_event:
                if stop_event.wait(timeout=interval_seconds):
                    break
            else:
                time.sleep(interval_seconds)


def load_local_scan_snapshot(state_path: str | Path = DEFAULT_STATE_PATH) -> dict[str, Any]:
    """Load latest persisted local scan snapshot for the dashboard."""
    p = Path(state_path)
    if not p.exists():
        return {"updated_at_utc": None, "watched_folders": [], "summary": {}, "records": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        entries = data.get("entries", {})
        records = list(entries.values()) if isinstance(entries, dict) else []
        order = {TIER_DANGEROUS: 0, TIER_AT_RISK: 1, TIER_ERROR: 2, TIER_SAFE: 3}
        records.sort(key=lambda r: (order.get(r.get("tier", ""), 9), -int(r.get("risk_score", 0)), r.get("file_name", "")))
        return {
            "updated_at_utc": data.get("updated_at_utc"),
            "watched_folders": data.get("watched_folders", []),
            "summary": data.get("summary", {}),
            "records": records,
        }
    except Exception:
        return {"updated_at_utc": None, "watched_folders": [], "summary": {}, "records": []}
