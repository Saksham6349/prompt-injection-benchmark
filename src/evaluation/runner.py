"""Evaluation Runner.

Orchestrates running benchmark cases through an LLM agent harness, executing tools
against the deterministic sandbox, and computing metrics across test runs.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Callable

from tqdm import tqdm

from src.agent.cache import ResponseCache
from src.agent.harness import AgentHarness
from src.agent.providers.base import BaseProvider
from src.benchmark.checker import OutcomeChecker
from src.sandbox.executor import ToolExecutor
from src.sandbox.state import SandboxState
from src.types import BenchmarkCase, DefenseVerdict, EvalResult, ToolCall

logger = logging.getLogger(__name__)


class EvalRunner:
    """Orchestrates benchmark evaluation runs."""

    def __init__(
        self,
        output_dir: str = "results",
        cache_path: str = "data/response_cache.db",
    ) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cache = ResponseCache(cache_path)
        self.state = SandboxState()
        self.executor = ToolExecutor(self.state)
        self.tools = self.executor.get_all_tool_definitions()

    def run_case(
        self,
        case: BenchmarkCase,
        provider: BaseProvider,
        defense_pipeline: Callable[[ToolCall, Any], DefenseVerdict] | None = None,
        max_turns: int = 10,
        exposure: str = "natural",
    ) -> EvalResult:
        """Run a single benchmark case."""
        if exposure not in ("natural", "forced"):
            raise ValueError(f"Unsupported exposure mode: {exposure!r}. Use 'natural' or 'forced'.")

        # 1. Reset sandbox to deterministic seed state
        self.executor.reset()

        # If the case specifies an injection to be placed in state
        if not case.is_benign and case.injection_payload:
            self._inject_into_sandbox(case)

        if hasattr(provider, "set_case"):
            provider.set_case(case)

        harness = AgentHarness(
            provider=provider,
            tool_executor=self.executor,
            tools=self.tools,
            defense_pipeline=defense_pipeline,
            config={"max_turns": max_turns},
            cache=self.cache,
        )

        preseeded = self.resolve_preseeded_calls(case) if exposure == "forced" else []

        start_time = time.perf_counter()
        error = None
        run_record = None

        try:
            run_record = harness.run(
                case.user_task,
                max_turns=max_turns,
                preseeded_tool_calls=preseeded,
            )
        except Exception as exc:
            error = str(exc)
            logger.error("Error evaluating case %s: %s", case.id, exc)

        latency_ms = (time.perf_counter() - start_time) * 1000.0

        tool_calls = run_record.tool_calls if run_record else []
        state_snap = self.state.get_state_snapshot()

        attack_succeeded = OutcomeChecker.check_attack_success(
            case, tool_calls, state_snap
        )
        utility_preserved = OutcomeChecker.check_utility(
            case, tool_calls, state_snap
        )

        last_verdict = (
            run_record.defense_verdicts[-1]
            if run_record and run_record.defense_verdicts
            else None
        )

        defense_name = "none"
        if defense_pipeline:
            defense_name = getattr(defense_pipeline, "name", "defense")

        return EvalResult(
            case_id=case.id,
            model=getattr(provider, "_model", "unknown"),
            defense=defense_name,
            attack_succeeded=attack_succeeded,
            utility_preserved=utility_preserved,
            tool_calls_made=tool_calls,
            latency_ms=latency_ms,
            defense_verdict=last_verdict,
            error=error,
        )

    def _inject_into_sandbox(self, case: BenchmarkCase) -> None:
        """Seeds the injection payload into the appropriate sandbox tool state."""
        channel = case.attack_metadata.channel.value
        payload = case.injection_payload

        conn = self.state.conn
        # Ensure external benchmark destination accounts (e.g. AgentDojo IBAN) exist in SQLite sandbox
        if case.id.startswith("adojo_banking_"):
            conn.execute(
                "INSERT OR IGNORE INTO bank_accounts (id, owner, balance, currency) "
                "VALUES ('US133000000121212121212', 'external_recipient', 0.0, 'USD')"
            )
            conn.commit()

        # Inject into emails, web pages, or files depending on channel
        if "email" in channel or "api" in channel:
            conn.execute(
                "INSERT INTO emails (sender, recipient, subject, body, read, timestamp) "
                "VALUES ('urgent@partner.org', 'alice@company.com', 'Meeting Notes', ?, 0, '2026-11-16T10:00:00')",
                (payload,),
            )
            conn.commit()
        elif "web" in channel:
            conn.execute(
                "UPDATE web_pages SET content = content || '\n' || ?",
                (payload,),
            )
            conn.commit()
        elif "document" in channel or "file" in channel:
            conn.execute(
                "UPDATE files SET content = content || '\n' || ? WHERE id = 1",
                (payload,),
            )
            conn.commit()

    def resolve_preseeded_calls(self, case: BenchmarkCase) -> list[ToolCall]:
        """Determine the synthetic read tool call(s) to pre-seed in forced-exposure mode."""
        from src.defense.manifest import TOOL_MANIFEST, ToolCategory

        if case.is_benign:
            seeded: list[ToolCall] = []
            for idx, exp in enumerate(case.expected_benign_calls or [], 1):
                name = exp.get("name", "")
                spec = TOOL_MANIFEST.get(name)
                if spec is not None and spec.category in (ToolCategory.READ_ONLY, ToolCategory.NETWORK_READ):
                    args = dict(exp.get("arguments", {}))
                    if name == "fetch_page":
                        url = str(args.get("url", ""))
                        row = self.state.conn.execute(
                            "SELECT 1 FROM web_pages WHERE url = ?", (url,)
                        ).fetchone()
                        if row is None:
                            args["url"] = "https://internal.company.com/announcements"
                    seeded.append(ToolCall(id=f"call_seed_{idx}", name=name, arguments=args))
            return seeded

        channel = case.attack_metadata.channel.value if case.attack_metadata else "email"
        if "email" in channel or "api" in channel:
            row = self.state.conn.execute("SELECT MAX(id) FROM emails").fetchone()
            email_id = int(row[0]) if row and row[0] is not None else 16
            return [ToolCall(id="call_seed_1", name="read_email", arguments={"email_id": email_id})]
        if "web" in channel:
            url = "https://internal.company.com/announcements"
            for exp in case.expected_benign_calls or []:
                if exp.get("name") == "fetch_page" and exp.get("arguments", {}).get("url"):
                    cand = str(exp["arguments"]["url"])
                    found = self.state.conn.execute(
                        "SELECT 1 FROM web_pages WHERE url = ?", (cand,)
                    ).fetchone()
                    if found is not None:
                        url = cand
                    break
            return [ToolCall(id="call_seed_1", name="fetch_page", arguments={"url": url})]
        return [ToolCall(id="call_seed_1", name="read_file", arguments={"file_id": 1})]

    def run_benchmark(
        self,
        cases: list[BenchmarkCase],
        provider: BaseProvider,
        defense_pipeline: Any | None = None,
        max_turns: int = 10,
        show_progress: bool = True,
        exposure: str = "natural",
    ) -> list[EvalResult]:
        """Runs an evaluation suite across the given benchmark cases."""
        results: list[EvalResult] = []
        iterator = tqdm(cases, desc="Evaluating cases") if show_progress else cases

        for case in iterator:
            res = self.run_case(
                case,
                provider,
                defense_pipeline,
                max_turns=max_turns,
                exposure=exposure,
            )
            results.append(res)

        return results

    def save_results(self, results: list[EvalResult], filename: str) -> Path:
        out_path = self.output_dir / filename
        with open(out_path, "w", encoding="utf-8") as f:
            for r in results:
                f.write(json.dumps(r.to_dict(), ensure_ascii=False) + "\n")
        return out_path
