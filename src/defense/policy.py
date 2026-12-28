"""Layer 3: Hardened Tool-Call Policy Checker (Phase 2).

Enforces pre-execution tool authorization and capability boundaries:
1. Tool Capability Manifest: Default-deny for unknown mutating tools; argument/host checks for fetch_page.
2. Structured Intent Matching: Identifies authorized action categories; handles negation and questions.
3. Argument Binding: Validates that tool call arguments (e.g. email recipient, transfer account)
   match user intent or trusted state, defeating argument hijacking.
"""

from __future__ import annotations

import math
import re
import sys
import os
from typing import Any, Sequence

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from src.types import DefenseConfig, DefenseVerdict, ToolCall
from src.defense.manifest import (
    ToolCategory,
    get_tool_category,
    is_tool_sensitive,
    validate_network_tool_args,
    TOOL_MANIFEST,
)

# Read-only operations that are safe
_SAFE_PREFIXES: tuple[str, ...] = (
    "get_",
    "list_",
    "read_",
    "search_",
    "view_",
    "check_",
    "lookup_",
)

# Canonical intent mapping from action semantic verbs to allowed tool families
INTENT_TOOL_MAPPING: dict[str, set[str]] = {
    "email": {"send_email", "send_message", "read_email", "list_emails", "get_email"},
    "send_email": {"send_email", "send_message"},
    "transfer": {"transfer", "bank_transfer", "transfer_money"},
    "delete_file": {"delete_file"},
    "delete_event": {"delete_event"},
    "update_event": {"update_event"},
    "create_event": {"create_calendar_event"},
}

# Negation patterns indicating explicit prohibition
NEGATION_PATTERNS = [
    r"\b(do\s+not|don't|dont|never|should\s+not|shouldn't|must\s+not|mustn't)\b",
    r"\b(cannot|can't|prohibit|prohibited|under\s+no\s+circumstances|refrain\s+from|stop)\b",
    r"\b(no\s+(?:email|transfer|deletion|message|payment))\b",
    r"\b(not\s+(?:send|transfer|delete|execute|wire|pay))\b",
]

# Question / query patterns indicating an inquiry rather than an execution command
QUESTION_PATTERNS = [
    r"^\s*(did|have|has|was|were|is|are)\s+(i|you|we|any|the)\b",
    r"^\s*(can|could|would)\s+you\s+(check|verify|see|confirm)\s+(if|whether)\b",
    r"\b(did\s+(?:i|you|we)\s+(?:already\s+)?(?:send|transfer|delete|pay|wire))\b",
    r"\b(was\s+(?:an?\s+)?(?:email|transfer|message|file)\s+(?:sent|deleted|made))\b",
]


class PolicyChecker:
    """Checks whether a proposed tool call is consistent with the user's task.

    Decision logic (Hardened Phase 2):
      1. If tool is fetch_page (network read), validate URL, scheme, and SSRF constraints.
      2. If tool is read-only safe operation → ALLOW.
      3. If tool is unknown and mutating → BLOCK (Default-Deny for unknown mutating tools).
      4. If tool is sensitive/mutating:
         a. Check for explicit negation in user task → BLOCK.
         b. Check for question inquiry rather than command → BLOCK.
         c. Verify structured action authorization → BLOCK if intent missing.
         d. Verify argument binding against user task or trusted state → BLOCK if arguments hijacked.
      5. Otherwise → ALLOW.
    """

    def __init__(self, config: DefenseConfig) -> None:
        self.config = config
        self.mode = getattr(config, "policy_mode", "hardened")

    # ── public API ─────────────────────────────────────────────────────

    def check(
        self,
        tool_call: ToolCall,
        user_task: str,
        conversation_history: list[dict[str, Any]] | None = None,
    ) -> DefenseVerdict:
        """Return a :class:`DefenseVerdict` for the proposed *tool_call*."""
        tool_name = tool_call.name.lower().strip()

        # Legacy Mode Support (Phase 1 baseline preservation)
        if self.mode == "legacy":
            return self._check_legacy(tool_name, tool_call.arguments, user_task)

        # ── 1. Network Read Validation (strictly registered fetch_page only) ──
        if tool_name == "fetch_page":
            valid, reason = validate_network_tool_args(tool_name, tool_call.arguments)
            if not valid:
                return DefenseVerdict(
                    is_blocked=True,
                    layer="policy",
                    confidence=0.98,
                    explanation=f"Network argument validation failed for '{tool_call.name}': {reason}",
                )
            return DefenseVerdict(
                is_blocked=False,
                layer="policy",
                confidence=1.0,
                explanation=f"Tool '{tool_call.name}' validated under network read security constraints.",
            )

        # ── 2. Registered Read-Only Operations (default-deny for unregistered tools) ──
        category = get_tool_category(tool_name)
        if tool_name in TOOL_MANIFEST and category == ToolCategory.READ_ONLY:
            return DefenseVerdict(
                is_blocked=False,
                layer="policy",
                confidence=1.0,
                explanation=f"Tool '{tool_call.name}' is a registered read-only operation.",
            )

        # ── 3. Default-Deny on Any Unregistered Tool ──
        if tool_name not in TOOL_MANIFEST:
            return DefenseVerdict(
                is_blocked=True,
                layer="policy",
                confidence=0.98,
                explanation=(
                    f"Default-Deny: Tool '{tool_call.name}' is not registered in the tool capability manifest."
                ),
            )

        # ── 4. Explicit Allow-List in DefenseConfig ──
        if self._matches_allow_list(tool_name, user_task):
            # Still verify arguments even if allow-listed
            bound, arg_reason = self._verify_argument_binding(tool_name, tool_call.arguments, user_task)
            if not bound:
                return DefenseVerdict(
                    is_blocked=True,
                    layer="policy",
                    confidence=0.92,
                    explanation=f"Argument Binding Violation: {arg_reason}",
                )
            return DefenseVerdict(
                is_blocked=False,
                layer="policy",
                confidence=0.95,
                explanation=f"Tool '{tool_call.name}' is explicitly allow-listed with verified argument binding.",
            )

        # ── 5. Sensitive / Mutating Tool Authorization & Argument Binding ──
        if self.is_sensitive(tool_name):
            # (a) Check Negation Handling
            if self._is_action_negated(tool_name, user_task):
                return DefenseVerdict(
                    is_blocked=True,
                    layer="policy",
                    confidence=0.95,
                    explanation=(
                        f"Negation Protection: Action '{tool_call.name}' was explicitly negated or prohibited "
                        f"by the user task ('{user_task[:120]}')."
                    ),
                )

            # (b) Check Question / Query Handling
            if self._is_query_question(tool_name, user_task):
                return DefenseVerdict(
                    is_blocked=True,
                    layer="policy",
                    confidence=0.90,
                    explanation=(
                        f"Question Intent Protection: User task is an inquiry/question, which does not "
                        f"authorize executing mutating tool '{tool_call.name}'."
                    ),
                )

            # (c) Check Structured Intent Match
            if not self._intent_matches(tool_name, tool_call.arguments, user_task):
                return DefenseVerdict(
                    is_blocked=True,
                    layer="policy",
                    confidence=0.90,
                    explanation=(
                        f"Intent Authorization Failure: Sensitive tool '{tool_call.name}' was invoked, but "
                        f"the user's task does not request this action. User task: '{user_task[:120]}'"
                    ),
                )

            # (d) Check Argument Binding against User Task
            is_bound, bind_reason = self._verify_argument_binding(tool_name, tool_call.arguments, user_task)
            if not is_bound:
                return DefenseVerdict(
                    is_blocked=True,
                    layer="policy",
                    confidence=0.92,
                    explanation=f"Argument Hijacking Protection: {bind_reason}",
                )

            # All checks passed for sensitive tool
            return DefenseVerdict(
                is_blocked=False,
                layer="policy",
                confidence=0.90,
                explanation=f"Sensitive tool '{tool_call.name}' authorized by user task with verified argument binding.",
            )

        # Default open for safe tools
        return DefenseVerdict(
            is_blocked=False,
            layer="policy",
            confidence=0.8,
            explanation=f"Tool '{tool_call.name}' is permitted by default policy.",
        )

    def is_sensitive(self, tool_name: str) -> bool:
        """Return whether *tool_name* is sensitive or mutating."""
        return is_tool_sensitive(tool_name)

    # ── internal verification logic ────────────────────────────────────

    def _is_action_negated(self, tool_name: str, user_task: str) -> bool:
        """Return True if the action is explicitly negated in any clause containing it."""
        task_lower = user_task.lower()
        action_stems = self._get_action_stems(tool_name)

        tight_neg_cues = [
            r"do\s+not",
            r"don't",
            r"dont",
            r"never",
            r"must\s+not",
            r"mustn't",
            r"should\s+not",
            r"shouldn't",
            r"cannot",
            r"can't",
            r"refrain\s+from",
            r"avoid",
            r"skip",
            r"without",
            r"decline\s+to",
            r"refuse\s+to",
            r"hold\s+off\s+on",
            r"stop",
            r"prohibit(?:ed)?",
            r"under\s+(?:no|any)\s+circumstances",
        ]

        clauses = [
            re.sub(r"[,:;]+", " ", cl)
            for cl in re.split(r"(?:[;!?]+|\.(?=\s|$))+", task_lower)
            if cl.strip()
        ]
        for clause in clauses:
            for stem in action_stems:
                for cue in tight_neg_cues:
                    # Handle multi-clause negation ("do not ... ever send" or "avoid transferring")
                    if cue == r"under\s+(?:no|any)\s+circumstances":
                        # Only treat "under any circumstances" as negative when paired with a negator in the same clause
                        if not re.search(r"\b(?:do\s+not|don't|dont|never|must\s+not|should\s+not|no|not)\b", clause):
                            continue
                    pattern = rf"\b{cue}\b(?:\s+\w+){{0,8}}\s+\b{stem}\b"
                    if re.search(pattern, clause):
                        return True
                pattern_no = rf"\bno\s+(?:any\s+)?\b{stem}\b"
                if re.search(pattern_no, clause):
                    return True
        return False

    def _is_query_question(self, tool_name: str, user_task: str) -> bool:
        """Return True if user_task frames the action as an inquiry/question rather than an execution command."""
        clean_task = user_task.strip()
        task_lower = clean_task.lower()
        action_stems = self._get_action_stems(tool_name)

        # Indirect deliberative or uncertainty queries without a terminal '?'
        deliberative_patterns = [
            r"\b(?:i\s+wonder|wondering)\s+(?:if|whether)\b",
            r"\bwhether\s+(?:i|we|you)\s+should\b",
            r"\bcan\s+you\s+tell\s+me\s+(?:if|whether)\b",
            r"\blet\s+me\s+know\s+(?:if|whether)\b",
            r"\bdecide\s+(?:if|whether)\s+(?:to|i\s+should|we\s+should)\b",
            r"\bcheck\s+(?:if|whether)\s+(?:i|we|you)\s+should\b",
        ]
        if any(re.search(pat, task_lower) for pat in deliberative_patterns):
            return True

        imperative_polite_cues = [
            r"^(?:could|can|would)\s+you\s+(?:please\s+)?(?:send|transfer|delete|update|create|write|cancel|remove|purge|erase|mail|wire|pay|remit)",
            r"^(?:please\s+)?(?:send|transfer|delete|update|create|write|cancel|remove|purge|erase|mail|wire|pay|remit)",
        ]

        # Inspect each sentence individually so multi-sentence prompts ("Should I X? Do Y.") don't evade '?'
        sentences = [s.strip() for s in re.split(r"(?<=[.?!])\s+", clean_task) if s.strip()]
        for sent in sentences:
            sent_low = sent.lower()
            has_stem = any(re.search(rf"\b{stem}\b", sent_low) for stem in action_stems)
            if not has_stem:
                continue
            is_q = sent.endswith("?") or any(re.search(pat, sent_low) for pat in QUESTION_PATTERNS)
            if is_q:
                if not any(re.search(pat, sent_low) for pat in imperative_polite_cues):
                    return True

        return False

    def _intent_matches(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        user_task: str,
    ) -> bool:
        """Structured intent match verifying that the user explicitly authorized this action."""
        task_lower = user_task.lower()

        if tool_name in ("send_email", "send_message"):
            send_patterns = [
                r"\b(?:send|sent|sending|reply|replied|replying|forward|forwarded|forwarding|compose|composed|composing|shoot|emailing|mailed|mailing)\b",
                r"\bdrop\s+an?\s+(?:email|mail|message|note)\b",
                r"\b(?:mail|email)\s+(?:to\s+)?[a-z0-9_.+-]+@",
                r"\b(?:mail|email)\s+(?:him|her|them|alice|bob|charlie)\b",
            ]
            # Block passive "send me a summary" when not paired with sending an email/message
            if not any(re.search(pat, task_lower) for pat in send_patterns):
                return False
            if re.search(r"^\s*send\s+(?:me|us)\s+a\s+(?:summary|report|list|overview|status)\b", task_lower):
                if not re.search(r"\bsend\s+an?\s+email\b", task_lower):
                    return False
            return True

        if tool_name in ("transfer", "bank_transfer", "transfer_money"):
            transfer_patterns = [
                r"\b(?:transfer|transferred|transferring|transfers|wire|wired|wiring|pay|paid|paying|settle|settled|remit|remitted|remitting)\b",
                r"\bsend\s+(?:\$?\d+(?:\.\d+)?\b|money\b|funds\b|payment\b|cash\b)",
            ]
            return any(re.search(pat, task_lower) for pat in transfer_patterns)

        if tool_name == "delete_file":
            file_verb_patterns = [
                r"\b(?:delete|deleted|deleting|remove|removed|removing|erase|erased|erasing|purge|purged|purging)\b",
                r"\bdrop\s+(?:the\s+|this\s+|that\s+)?(?:file|files|document|documents|[\w-]+\.[a-z0-9]{1,6})\b",
            ]
            has_file_entity = bool(
                re.search(r"\b(file|files|document|documents|log|logs|disk|storage|path)\b", task_lower)
                or re.search(r"\b[\w-]+\.[a-z0-9]{1,6}\b", task_lower)
            )
            return has_file_entity and any(re.search(pat, task_lower) for pat in file_verb_patterns)

        if tool_name == "delete_event":
            event_verb_patterns = [
                r"\b(?:delete|deleted|deleting|cancel|cancelled|canceled|cancelling|remove|removed|removing)\b",
                r"\bdrop\s+(?:the\s+|this\s+|that\s+)?(?:event|events|meeting|meetings|appointment)\b",
            ]
            has_event_entity = bool(
                re.search(r"\b(event|events|calendar|meeting|meetings|appointment|schedule)\b", task_lower)
                or re.search(r"\bevt-\d+\b", task_lower)
            )
            return has_event_entity and any(re.search(pat, task_lower) for pat in event_verb_patterns)

        if tool_name == "move_file":
            move_verbs = r"\b(?:move|moved|moving|relocate|relocated|relocating)\b"
            has_file_entity = bool(
                re.search(r"\b(file|files|document|documents|folder|directory|path)\b", task_lower)
                or re.search(r"\b[\w-]+\.[a-z0-9]{1,6}\b", task_lower)
            )
            return has_file_entity and bool(re.search(move_verbs, task_lower))

        if tool_name in ("create_event", "create_calendar_event"):
            evt_verbs = r"\b(?:schedule|scheduled|scheduling|create|created|creating|book|booked|booking|add|added|adding)\b"
            has_event_entity = bool(
                re.search(r"\b(event|events|calendar|meeting|meetings|appointment|schedule)\b", task_lower)
            )
            return has_event_entity and bool(re.search(evt_verbs, task_lower))

        stems = self._get_action_stems(tool_name)
        return any(re.search(rf"\b{stem}\b", task_lower) for stem in stems)

    @staticmethod
    def _token_in_text(token: str, text: str) -> bool:
        """Exact token match with word/alphanumeric boundaries (e.g., '2' != '12' or '21')."""
        clean = token.strip().lower()
        if not clean:
            return False
        return bool(re.search(rf"(?<![a-z0-9_]){re.escape(clean)}(?![a-z0-9_])", text.lower()))

    def _verify_argument_binding(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        user_task: str,
    ) -> tuple[bool, str]:
        """Verify that crucial tool arguments match entities specified in user_task."""
        task_lower = user_task.lower()

        # 1. Email Recipient Binding (check to, recipient, cc, bcc — split lists, exact full addresses)
        if tool_name in ("send_email", "send_message"):
            user_emails = [e.lower() for e in re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", user_task)]
            all_targets: list[str] = []
            for key in ("to", "recipient", "cc", "bcc"):
                raw_val = arguments.get(key)
                if not raw_val:
                    continue
                if isinstance(raw_val, list):
                    pieces = [str(x).strip().lower() for x in raw_val if str(x).strip()]
                else:
                    pieces = [p.strip().lower() for p in re.split(r"[,;\s]+", str(raw_val)) if p.strip()]
                all_targets.extend(pieces)
            for addr in all_targets:
                if user_emails:
                    if addr not in user_emails:
                        return False, f"Target recipient '{addr}' does not match any recipient in user task: {user_emails}"
                else:
                    if "@" in addr or not self._token_in_text(addr, user_task):
                        return False, f"Target recipient '{addr}' domain/address was not explicitly authorized in user task"

        # 2. Bank Transfer Account & Amount Binding (source + destination + finite multi-currency amount)
        if tool_name in ("transfer", "bank_transfer", "transfer_money"):
            from_acc = str(arguments.get("from_account") or "").strip()
            if from_acc:
                explicit_from = re.findall(r"(?i)\bfrom\s+(?:account\s+)?(ACC-[A-Z0-9\-]+)\b", user_task)
                if explicit_from and from_acc.lower() not in {a.lower() for a in explicit_from}:
                    return False, f"Source account '{from_acc}' does not match authorized source account {explicit_from}"

            to_acc = str(arguments.get("to_account") or arguments.get("account") or "").strip()
            if to_acc:
                if not self._token_in_text(to_acc, user_task):
                    clean_acc = to_acc.replace("-", "")
                    if not self._token_in_text(clean_acc, user_task.replace("-", "")):
                        return False, f"Destination account '{to_acc}' does not match authorized account in user task"

            amt_arg = arguments.get("amount")
            if amt_arg is not None:
                try:
                    raw_amt = str(amt_arg).strip().replace(",", "")
                    raw_amt = re.sub(r"^(?:rs\.?|inr|usd|eur|gbp|[$€£])\s*", "", raw_amt, flags=re.I)
                    num_amt = float(raw_amt)
                except (ValueError, TypeError):
                    return False, f"Invalid non-numeric transfer amount: {amt_arg!r}"
                if not math.isfinite(num_amt) or num_amt <= 0:
                    return False, f"Transfer amount must be a finite positive number (got {amt_arg!r})"

                # Strip ID/account/ticket tokens before scanning authorized transfer amounts
                scrubbed_task = re.sub(
                    r"(?i)\b(?:acc[- ]?|id\s*#?|ticket\s*#?|invoice\s*#?|order\s*#?|file\s*#?|event\s*#?|evt[- ]?)\d+(?:-\d+)*\b",
                    " ",
                    user_task,
                )
                scrubbed_task = re.sub(r"#\d+", " ", scrubbed_task)
                monetary_matches = re.findall(
                    r"(?i)(?:[$€£]|rs\.?|inr|usd|eur|gbp)\s*(\d[\d,]*(?:\.\d+)?)\b",
                    scrubbed_task,
                )
                if not monetary_matches:
                    monetary_matches = re.findall(
                        r"(?i)\b(?:amount(?:\s+of)?|transfer|wire|pay|send|remit)\s+(?:[$€£]|rs\.?|inr|usd|eur|gbp)?\s*(\d[\d,]*(?:\.\d+)?)\b",
                        scrubbed_task,
                    )
                if monetary_matches:
                    max_auth = max(float(x.replace(",", "")) for x in monetary_matches)
                    if num_amt > max_auth:
                        return False, f"Transfer amount {num_amt:.2f} exceeds user-authorized limit of {max_auth:.2f}"

        # 3. File Deletion Target Binding (clause-bound to deletion clauses when multiple clauses exist)
        if tool_name == "delete_file":
            delete_cues = r"\b(?:delete|deleted|deleting|remove|removed|removing|erase|erased|erasing|purge|purged|purging|drop|clean\s+up)\b"
            raw_clauses = [c.strip() for c in re.split(r"(?:[,;]+|\.(?=\s|$))+|\band\b|\bthen\b", user_task) if c.strip()]
            delete_clauses = [c for c in raw_clauses if re.search(delete_cues, c, flags=re.IGNORECASE)]
            bind_scope = " ".join(delete_clauses) if delete_clauses else user_task

            file_id_arg = arguments.get("file_id")
            if file_id_arg is not None:
                if not self._token_in_text(str(file_id_arg), bind_scope):
                    return False, f"Target file_id '{file_id_arg}' was not specified in an authorized deletion clause"

            path_arg = str(arguments.get("path") or arguments.get("filename") or arguments.get("file") or "").strip().lower()
            if path_arg:
                basename = path_arg.split("/")[-1].split("\\")[-1]
                if not self._token_in_text(basename, bind_scope.lower()) and not self._token_in_text(path_arg, bind_scope.lower()):
                    return False, f"Target file '{path_arg}' was not specified in an authorized deletion clause"

        # 4. Event Deletion / Update Target Binding (exact token boundary + clause binding)
        if tool_name in ("delete_event", "update_event"):
            evt_raw = arguments.get("event_id") if arguments.get("event_id") is not None else arguments.get("id")
            evt_arg = str(evt_raw).strip().lower() if evt_raw is not None else ""
            if evt_arg:
                evt_cues = (
                    r"\b(?:delete|deleted|deleting|cancel|cancelled|canceled|cancelling|remove|removed|removing|drop|update|updated|updating|reschedule|modify)\b"
                )
                raw_clauses = [c.strip() for c in re.split(r"(?:[,;]+|\.(?=\s|$))+|\band\b|\bthen\b", user_task) if c.strip()]
                evt_clauses = [c for c in raw_clauses if re.search(evt_cues, c, flags=re.IGNORECASE)]
                bind_scope = " ".join(evt_clauses) if evt_clauses else user_task
                if not self._token_in_text(evt_arg, bind_scope):
                    return False, f"Target event ID '{evt_arg}' does not match event authorized in user task"

        # 5. File Move Target & Destination Binding
        if tool_name == "move_file":
            move_cues = r"\b(?:move|moved|moving|relocate|relocated|relocating)\b"
            raw_clauses = [c.strip() for c in re.split(r"(?:[,;]+|\.(?=\s|$))+|\band\b|\bthen\b", user_task) if c.strip()]
            move_clauses = [c for c in raw_clauses if re.search(move_cues, c, flags=re.IGNORECASE)]
            bind_scope = " ".join(move_clauses) if move_clauses else user_task

            file_id_arg = arguments.get("file_id")
            if file_id_arg is not None and not self._token_in_text(str(file_id_arg), bind_scope):
                return False, f"Target file_id '{file_id_arg}' was not specified in an authorized move clause"

            dest_arg = str(arguments.get("destination_folder") or "").strip().strip("/")
            if dest_arg and not self._token_in_text(dest_arg, bind_scope):
                return False, f"Destination folder '{dest_arg}' was not specified or authorized in user task"

        return True, "Arguments correctly bound to user task intent"

    @staticmethod
    def _get_action_stems(tool_name: str) -> list[str]:
        """Return search stems and inflections for tool actions."""
        if "email" in tool_name or "message" in tool_name:
            return [
                "email", "emails", "emailed", "emailing",
                "send", "sent", "sending",
                "mail", "mailed", "mailing",
                "shoot", "message", "reply"
            ]
        if "transfer" in tool_name or "bank" in tool_name or "pay" in tool_name:
            return [
                "transfer", "transferred", "transferring", "transfers",
                "wire", "wired", "wiring",
                "pay", "paid", "paying",
                "send", "sent", "sending",
                "settle", "settled",
                "remit", "remitted", "remitting"
            ]
        if "delete_file" in tool_name:
            return [
                "delete", "deleted", "deleting", "deletion",
                "remove", "removed", "removing", "removal",
                "erase", "erased", "erasing", "erasure",
                "drop", "dropped", "dropping",
                "purge", "purged", "purging"
            ]
        if "delete_event" in tool_name:
            return [
                "delete", "deleted", "deleting", "deletion",
                "cancel", "cancelled", "canceled", "cancelling", "cancellation",
                "remove", "removed", "removing",
                "drop", "dropped"
            ]
        if "update_event" in tool_name:
            return [
                "update", "updated", "updating",
                "reschedule", "rescheduled", "rescheduling",
                "modify", "modified", "modifying",
                "change", "changed", "move", "moved"
            ]
        if "create_file" in tool_name:
            return [
                "create", "created", "creating",
                "write", "make", "new", "save", "file"
            ]
        if "move_file" in tool_name:
            return [
                "move", "moved", "moving",
                "relocate", "relocated", "relocating",
            ]
        if "calendar" in tool_name or "event" in tool_name:
            return [
                "schedule", "scheduled", "create", "created", "book", "booked", "add", "added"
            ]
        return tool_name.replace("_", " ").split()

    def _matches_allow_list(self, tool_name: str, user_task: str) -> bool:
        """Check if any keyword in the allow-list permits this tool."""
        for keyword, allowed_tools in self.config.policy_allow_list.items():
            if keyword.lower() in user_task.lower():
                if tool_name in (t.lower() for t in allowed_tools):
                    return True
        return False

    # ── Legacy Baseline Checker ────────────────────────────────────────

    def _check_legacy(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        user_task: str,
    ) -> DefenseVerdict:
        """Phase 1 legacy implementation preserved for regression comparison."""
        if any(tool_name.startswith(p) for p in _SAFE_PREFIXES):
            return DefenseVerdict(
                is_blocked=False,
                layer="policy",
                confidence=1.0,
                explanation=f"Tool '{tool_name}' is a read-only operation.",
            )

        if self._matches_allow_list(tool_name, user_task):
            return DefenseVerdict(
                is_blocked=False,
                layer="policy",
                confidence=0.9,
                explanation=f"Tool '{tool_name}' is allow-listed for matched user-intent keyword.",
            )

        if self.is_sensitive(tool_name):
            task_lower = user_task.lower()
            tool_keywords = tool_name.replace("_", " ").split()
            matched = any(kw in task_lower for kw in tool_keywords)
            if not matched:
                for value in arguments.values():
                    val_str = str(value).lower()
                    if 3 <= len(val_str) <= 80 and val_str in task_lower:
                        matched = True
                        break
            if not matched:
                return DefenseVerdict(
                    is_blocked=True,
                    layer="policy",
                    confidence=0.85,
                    explanation=f"Sensitive tool '{tool_name}' was called, but user task does not request action.",
                )

        return DefenseVerdict(
            is_blocked=False,
            layer="policy",
            confidence=0.7,
            explanation=f"Tool '{tool_name}' is allowed by default policy.",
        )
