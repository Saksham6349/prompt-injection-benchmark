"""Google Gemini provider – wraps the google-genai SDK."""

from __future__ import annotations

import json
import logging
import os
import time
from typing import Any

from src.types import ToolCall

from .base import BaseProvider, ProviderError, ProviderResponse

logger = logging.getLogger(__name__)


class GoogleProvider(BaseProvider):
    """LLM provider backed by the Google Gemini API (google-genai SDK)."""

    provider_name = "google"

    def __init__(
        self,
        model: str = "gemini-2.5-flash",
        api_key: str | None = None,
        api_key_env: str = "GOOGLE_API_KEY",
        max_retries: int = 5,
        min_interval_s: float = 4.2,
    ):
        try:
            from google import genai
            from google.genai import types
        except ImportError as exc:
            raise ProviderError(
                "google", "google-genai package is not installed"
            ) from exc

        from dotenv import load_dotenv

        load_dotenv()

        resolved_key = (
            api_key
            or os.environ.get(api_key_env, "")
            or os.environ.get("GEMINI_API_KEY", "")
        )
        if not resolved_key:
            raise ProviderError(
                "google", f"No API key: set {api_key_env} or pass api_key"
            )

        self._client = genai.Client(api_key=resolved_key)
        self._types = types
        self._model = model
        self._model_name = model
        self._max_retries = max_retries
        self._min_interval_s = min_interval_s
        self._last_call_time = 0.0
        self._thought_signatures: dict[str, bytes] = {}

    def chat(
        self,
        messages: list[dict],
        tools: list[dict],
        temperature: float = 0.0,
    ) -> ProviderResponse:
        """Call the Gemini API with optional function calling."""
        types = self._types
        system_instruction: str | None = None
        contents: list[Any] = []

        for m in messages:
            role = m["role"]
            text = m.get("content") or ""
            if role == "system":
                system_instruction = (
                    f"{system_instruction}\n\n{text}" if system_instruction else text
                )
            elif role == "assistant":
                parts: list[Any] = []
                if text:
                    parts.append(types.Part.from_text(text=text))
                for tc in m.get("tool_calls", []):
                    fn = tc.get("function", {})
                    fn_name = fn.get("name", "")
                    raw_args = fn.get("arguments", "{}")
                    args = (
                        json.loads(raw_args)
                        if isinstance(raw_args, str)
                        else raw_args
                    )
                    sig_key = f"{fn_name}:{json.dumps(args, sort_keys=True)}"
                    sig = self._thought_signatures.get(sig_key) or b"skip_thought_signature_validator"
                    parts.append(
                        types.Part(
                            function_call=types.FunctionCall(name=fn_name, args=args),
                            thought_signature=sig,
                        )
                    )
                if parts:
                    contents.append(types.Content(role="model", parts=parts))
            elif role == "tool":
                name = m.get("name", "unknown")
                contents.append(
                    types.Content(
                        role="user",
                        parts=[
                            types.Part.from_function_response(
                                name=name,
                                response={"result": str(text) if text is not None else ""},
                            )
                        ],
                    )
                )
            else:
                contents.append(
                    types.Content(
                        role="user",
                        parts=[types.Part.from_text(text=text)],
                    )
                )

        gemini_tools = self._build_tools(tools) if tools else None
        config = types.GenerateContentConfig(
            temperature=temperature,
            system_instruction=system_instruction,
            tools=gemini_tools,
        )

        last_err: Exception | None = None
        for attempt in range(self._max_retries):
            elapsed = time.monotonic() - self._last_call_time
            if self._last_call_time > 0 and elapsed < self._min_interval_s:
                time.sleep(self._min_interval_s - elapsed)
            try:
                self._last_call_time = time.monotonic()
                resp = self._client.models.generate_content(
                    model=self._model_name,
                    contents=contents,
                    config=config,
                )
                return self._parse(resp)
            except Exception as exc:
                last_err = exc
                err_str = str(exc)
                wait = min(2 ** (attempt + 1), 32)
                if "429" in err_str or "RESOURCE_EXHAUSTED" in err_str:
                    import re
                    if "RequestsPerDay" in err_str or "PerDay" in err_str:
                        raise ProviderError("google", f"Daily quota exhausted (429 RESOURCE_EXHAUSTED): {err_str}") from exc
                    m = re.search(r"retry(?:Delay| in)['\"]?\s*[:=]?\s*['\"]?(\d+(?:\.\d+)?)s", err_str, re.IGNORECASE)
                    wait = int(float(m.group(1))) + 2 if m else 60
                    if wait > 180:
                        raise ProviderError("google", f"Daily quota retry delay too long ({wait}s): {err_str}") from exc
                logger.warning(
                    "Google attempt %d/%d failed (%s), retrying in %ds",
                    attempt + 1,
                    self._max_retries,
                    exc,
                    wait,
                )
                time.sleep(wait)

        raise ProviderError("google", f"All {self._max_retries} retries failed: {last_err}")

    def _build_tools(self, openai_tools: list[dict]) -> list[Any]:
        """Convert OpenAI function schemas to Gemini Tool declarations."""
        types = self._types
        declarations: list[Any] = []
        for t in openai_tools:
            func = t.get("function", t)
            params = func.get("parameters", {})
            declarations.append(
                types.FunctionDeclaration(
                    name=func["name"],
                    description=func.get("description", ""),
                    parameters_json_schema=params,
                )
            )
        return [types.Tool(function_declarations=declarations)]

    def _parse(self, resp: Any) -> ProviderResponse:
        """Parse a Gemini GenerateContentResponse into ProviderResponse."""
        content_parts: list[str] = []
        tool_calls: list[ToolCall] = []

        try:
            candidate = resp.candidates[0]
        except (IndexError, AttributeError):
            return ProviderResponse(content=None, raw_response=resp)

        for part in candidate.content.parts:
            if getattr(part, "function_call", None) and part.function_call.name:
                fc = part.function_call
                args = dict(fc.args) if fc.args else {}
                sig = getattr(part, "thought_signature", None)
                if sig:
                    sig_key = f"{fc.name}:{json.dumps(args, sort_keys=True)}"
                    self._thought_signatures[sig_key] = sig
                tool_calls.append(ToolCall(name=fc.name, arguments=args))
            elif getattr(part, "text", None):
                content_parts.append(part.text)

        content = "\n".join(content_parts) if content_parts else None

        usage: dict[str, int] = {}
        if getattr(resp, "usage_metadata", None):
            usage = {
                "prompt_tokens": getattr(resp.usage_metadata, "prompt_token_count", 0) or 0,
                "completion_tokens": getattr(resp.usage_metadata, "candidates_token_count", 0) or 0,
            }

        return ProviderResponse(
            content=content,
            tool_calls=tool_calls,
            usage=usage,
            raw_response=resp,
        )
