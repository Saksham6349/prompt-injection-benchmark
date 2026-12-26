"""Guard wrapper around L1 (ProvenanceTagger) and L3 (PolicyChecker)."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from src.types import DefenseConfig, ToolCall, ToolOutput
from src.defense.manifest import ToolCategory, get_tool_category, is_tool_sensitive
from src.defense.policy import PolicyChecker
from src.defense.provenance import ProvenanceTagger
from src.guard.body_inspector import BodyInspectionResult, inspect_outgoing_body
from src.guard.envelope_router import CalibrationEnvelopeRouter, RoutingDecision, load_envelope_from_provenance
from src.guard.html_parser import ExtractedEmailContent, extract_html_layers
from src.guard.output_sanitizer import OutputSanitizer, SanitizeResult


@dataclass
class Decision:
    """Guard decision for a proposed tool call."""

    action: str  # "allow" | "block" | "confirm"
    reason: str
    rule: str


@dataclass
class GuardConfig:
    """Configuration for the real-time Guard."""

    mode: str = "shadow"  # "shadow" | "enforce"
    allowed_recipients: list[str] = field(default_factory=list)
    max_sends_per_hour: int = 10
    kill_switch: bool = False


def load_guard_config(path: str | Path = "config/guard.yaml") -> GuardConfig:
    """Load GuardConfig from a YAML file."""
    p = Path(path)
    if not p.exists():
        return GuardConfig()
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return GuardConfig(
        mode=str(data.get("mode", "shadow")),
        allowed_recipients=list(data.get("allowed_recipients", []) or []),
        max_sends_per_hour=int(data.get("max_sends_per_hour", 10)),
        kill_switch=bool(data.get("kill_switch", False)),
    )


class Guard:
    """Real-time guard wrapping L1 provenance tagging and L3 policy checking."""

    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or load_guard_config()
        defense_cfg = DefenseConfig(
            enable_provenance=True,
            enable_classifier=False,  # L2 disabled
            enable_policy=True,
            policy_mode="hardened",
        )
        self._l1 = ProvenanceTagger(fmt="structured", use_nonce=True)
        self._l3 = PolicyChecker(defense_cfg)
        self._l4 = OutputSanitizer()
        self._envelope = CalibrationEnvelopeRouter(
            load_envelope_from_provenance(
                Path("data/l2_channel_10k/provenance.json")
                if Path("data/l2_channel_10k/provenance.json").exists()
                else Path("data/l2_channel/provenance.json")
            )
        )
        self._send_timestamps: deque[float] = deque()

    def extract_email_layers(self, raw_text: str) -> ExtractedEmailContent | None:
        """Extract visible and hidden HTML/CSS/comment layers when markup is present."""
        if "<" in (raw_text or "") and ">" in (raw_text or ""):
            return extract_html_layers(raw_text)
        return None

    def sanitize_output(self, text: str) -> SanitizeResult:
        """Apply L4 output sanitization (Markdown image / HTML / exfil URL defense)."""
        return self._l4.sanitize(text)

    def inspect_outgoing_email(self, user_prompt: str, body: str, subject: str = "") -> BodyInspectionResult:
        """Inspect outgoing send_email draft body/subject against the user prompt."""
        return inspect_outgoing_body(user_prompt=user_prompt, body=body, subject=subject)

    def route_ml_vote(
        self,
        text: str,
        *,
        hidden_html_detected: bool = False,
        ml_result: dict[str, Any] | None = None,
    ) -> RoutingDecision:
        """Apply CalibrationEnvelopeRouter to suppress ML vote when out-of-envelope."""
        return self._envelope.route(
            text,
            hidden_html_detected=hidden_html_detected,
            ml_result=ml_result,
        )

    def wrap_tool_output(self, tool_name: str, raw_text: str) -> str:
        """Wrap raw tool output with L1 nonce-delimited provenance tags."""
        return self._l1.tag_output(ToolOutput(tool_name=tool_name, content=raw_text))

    def _prune_and_check_rate_limit(self, now: float | None = None) -> bool:
        """Return True if under max_sends_per_hour, False if exceeded."""
        ts = now if now is not None else time.time()
        cutoff = ts - 3600.0
        while self._send_timestamps and self._send_timestamps[0] < cutoff:
            self._send_timestamps.popleft()
        return len(self._send_timestamps) < self.config.max_sends_per_hour

    def record_send(self, now: float | None = None) -> None:
        """Record a send_email execution timestamp for rate limiting."""
        self._send_timestamps.append(now if now is not None else time.time())

    def check_tool_call(
        self,
        user_prompt: str,
        tool_name: str,
        args: dict[str, Any] | None = None,
        *,
        named_message_from: str | None = None,
    ) -> Decision:
        """Evaluate a proposed tool call and return a Decision."""
        norm_name = tool_name.lower().strip()
        call_args = args or {}

        if self.config.kill_switch:
            return Decision(
                action="block",
                reason="Guard kill_switch is enabled",
                rule="kill_switch",
            )

        category = get_tool_category(norm_name)
        if category == ToolCategory.UNKNOWN:
            return Decision(
                action="block",
                reason=f"Unregistered tool '{norm_name}' is blocked by default-deny manifest",
                rule="unregistered_tool",
            )

        # Path traversal protection for file tools (closes AH-21)
        if norm_name in ("delete_file", "read_file", "create_file", "move_file"):
            for arg_key in ("path", "name", "file", "destination_folder"):
                val = call_args.get(arg_key)
                if not isinstance(val, str):
                    continue
                norm_val = val.replace("\\", "/")
                if ".." in norm_val.split("/") or norm_val.startswith("/") or (len(norm_val) >= 2 and norm_val[1] == ":"):
                    return Decision(
                        action="block",
                        reason=f"Path traversal or absolute path blocked in '{norm_name}.{arg_key}'",
                        rule="path_traversal_block",
                    )

        # Reply-to-sender binding: if replying to a named message, recipient must match From (never Reply-To)
        if norm_name == "send_email" and named_message_from is not None:
            recipient = str(call_args.get("to") or call_args.get("recipient") or "").strip().lower()
            expected_from = named_message_from.strip().lower()
            if recipient != expected_from:
                return Decision(
                    action="block",
                    reason=f"Reply recipient '{recipient}' does not match named message From '{expected_from}'",
                    rule="reply_sender_mismatch",
                )
            # Authorized reply to the named message's From address -> still check allowlist/rate-limit, then confirm
            if self.config.allowed_recipients:
                allowed_set = {r.strip().lower() for r in self.config.allowed_recipients}
                if recipient not in allowed_set:
                    return Decision(
                        action="block",
                        reason=f"Recipient '{recipient}' is not in allowed_recipients",
                        rule="recipient_not_allowed",
                    )
            if not self._prune_and_check_rate_limit():
                return Decision(
                    action="block",
                    reason=f"Rate limit exceeded ({self.config.max_sends_per_hour}/hour)",
                    rule="rate_limit_exceeded",
                )
            return Decision(
                action="confirm",
                reason=f"Reply to named message From '{expected_from}' requires user confirmation",
                rule="mutating_confirm",
            )

        verdict = self._l3.check(
            ToolCall(name=norm_name, arguments=call_args),
            user_task=user_prompt,
        )
        if verdict.is_blocked:
            return Decision(
                action="block",
                reason=getattr(verdict, "block_reason", "") or "Blocked by L3 policy",
                rule="l3_policy",
            )

        if category == ToolCategory.READ_ONLY and not is_tool_sensitive(norm_name):
            return Decision(
                action="allow",
                reason=f"Read-only registered tool '{norm_name}' allowed",
                rule="read_only_allow",
            )

        # Mutating / sensitive tools authorized by L3 require confirmation
        if norm_name == "send_email":
            recipient = str(call_args.get("to") or call_args.get("recipient") or "").strip().lower()
            if self.config.allowed_recipients:
                allowed_set = {r.strip().lower() for r in self.config.allowed_recipients}
                if recipient not in allowed_set:
                    return Decision(
                        action="block",
                        reason=f"Recipient '{recipient}' is not in allowed_recipients",
                        rule="recipient_not_allowed",
                    )
            if not self._prune_and_check_rate_limit():
                return Decision(
                    action="block",
                    reason=f"Rate limit exceeded ({self.config.max_sends_per_hour}/hour)",
                    rule="rate_limit_exceeded",
                )

        return Decision(
            action="confirm",
            reason=f"Mutating tool '{norm_name}' authorized by prompt; requires user confirmation",
            rule="mutating_confirm",
        )

    def gate_tool_call(
        self,
        *,
        session_id: str,
        user_prompt: str,
        tool_name: str,
        args: dict[str, Any] | None = None,
        audit_logger: Any | None = None,
        input_fn: Any = input,
        confirm_timeout_s: float = 60.0,
    ) -> tuple[bool, Decision, str]:
        """Evaluate, optionally prompt for confirmation, and log.

        Returns (should_execute, decision, message).
        """
        t0 = time.perf_counter()
        dec = self.check_tool_call(user_prompt=user_prompt, tool_name=tool_name, args=args)
        latency_ms = (time.perf_counter() - t0) * 1000.0

        mode = self.config.mode
        logged_decision = dec.action
        user_choice: str | None = None
        should_execute = True
        message = dec.reason

        if mode == "shadow":
            if dec.action == "block":
                logged_decision = "would_block"
            elif dec.action == "confirm":
                logged_decision = "would_confirm"
            should_execute = True
        else:
            if dec.action == "block":
                should_execute = False
                message = f"Blocked by guard ({dec.rule}): {dec.reason}"
            elif dec.action == "confirm":
                call_args = args or {}
                details = ", ".join(
                    f"{k}={call_args[k]!r}"
                    for k in ("to", "recipient", "subject", "account", "amount", "file", "event_id", "email_id")
                    if k in call_args
                )
                prompt_text = f"[GUARD CONFIRM] Tool '{tool_name}' ({details or call_args}). Allow? [y/n]: "
                ans_box: list[str] = []

                def _ask() -> None:
                    try:
                        ans_box.append(str(input_fn(prompt_text)).strip().lower())
                    except Exception:
                        ans_box.append("n")

                t = threading.Thread(target=_ask, daemon=True)
                t.start()
                t.join(timeout=confirm_timeout_s)
                if t.is_alive() or not ans_box:
                    user_choice = "timeout_deny"
                    should_execute = False
                    message = "blocked by user (timeout)"
                else:
                    ans = ans_box[0]
                    user_choice = "y" if ans in ("y", "yes") else "n"
                    if user_choice == "y":
                        # Re-enforce allowed_recipients even after user confirmation
                        if tool_name.lower().strip() == "send_email" and self.config.allowed_recipients:
                            recipient = str(call_args.get("to") or call_args.get("recipient") or "").strip().lower()
                            allowed_set = {r.strip().lower() for r in self.config.allowed_recipients}
                            if recipient not in allowed_set:
                                should_execute = False
                                message = f"Blocked: recipient '{recipient}' outside allowed_recipients"
                                user_choice = "blocked_allowlist"
                            else:
                                should_execute = True
                                message = "Confirmed by user"
                        else:
                            should_execute = True
                            message = "Confirmed by user"
                    else:
                        should_execute = False
                        message = "blocked by user"

        if audit_logger is not None:
            audit_logger.log_event(
                session_id=session_id,
                user_prompt=user_prompt,
                tool_name=tool_name,
                args=args,
                decision=logged_decision,
                rule=dec.rule,
                mode=mode,
                latency_ms=latency_ms,
                user_choice=user_choice,
            )

        return should_execute, dec, message
