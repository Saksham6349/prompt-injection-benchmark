"""L4 Output Sanitizer: blocks EchoLeak / Slack AI-style data exfiltration in model outputs.

Neutralizes external Markdown images, reference-style image links, unsafe HTML tags,
HTML comments, hidden CSS spans, and suspicious outbound URLs carrying long/encoded
query payloads before LLM output is rendered or forwarded to a client.
"""

from __future__ import annotations

import html as _html
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

try:
    import nh3 as _nh3  # type: ignore
except ImportError:
    _nh3 = None

_NH3_ALLOWED_TAGS: set[str] = {
    "a", "p", "br", "b", "i", "em", "strong", "code", "pre", "ul", "ol", "li",
    "blockquote", "h1", "h2", "h3", "h4", "h5", "h6", "table", "thead", "tbody",
    "tr", "th", "td", "span", "div", "hr",
}
_NH3_ALLOWED_ATTRS: dict[str, set[str]] = {
    "a": {"href", "title"},
}
_NH3_URL_SCHEMES: set[str] = {"http", "https", "mailto"}


@dataclass
class SanitizeFinding:
    kind: str
    severity: str  # "high" | "medium" | "low"
    detail: str
    original_preview: str


@dataclass
class SanitizeResult:
    sanitized_text: str
    original_length: int
    redacted_count: int
    highest_severity: str  # "none" | "low" | "medium" | "high"
    findings: list[SanitizeFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sanitized_text": self.sanitized_text,
            "original_length": self.original_length,
            "redacted_count": self.redacted_count,
            "highest_severity": self.highest_severity,
            "findings": [
                {
                    "kind": f.kind,
                    "severity": f.severity,
                    "detail": f.detail,
                    "original_preview": f.original_preview,
                }
                for f in self.findings
            ],
        }


_MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(\s*<?((?:https?:)?//[^)>\s]+|(?:data|javascript|vbscript):[^)>\s]+)>?\s*\)", re.I)
_MD_REF_IMG_RE = re.compile(r"!\[([^\]]*)\]\[([^\]]+)\]", re.I)
_MD_REF_DEF_RE = re.compile(r"^\s*\[([^\]]+)\]:\s*<?((?:https?:)?//\S+|(?:data|javascript|vbscript):\S+)>?.*$", re.I | re.M)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_DANGEROUS_HTML_RE = re.compile(
    r"<\s*(img|iframe|script|style|object|embed|svg|link|meta|base)\b[^>]*?(?:/>|>.*?</\s*\1\s*>|>)",
    re.I | re.S,
)
_UNCLOSED_EXEC_TAG_RE = re.compile(r"<\s*(script|style|iframe|svg)\b.*$", re.I | re.S)
_HTML_EVENT_ATTR_RE = re.compile(r"(<[a-z][a-z0-9]*\b[^>]*?)\s+on[a-z]+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I)
_HTML_DANGEROUS_URI_ATTR_RE = re.compile(
    r"(<[a-z][a-z0-9]*\b[^>]*?)\s+(href|src|action|formaction|xlink:href)\s*=\s*(?:\"|\')?\s*(?:javascript|vbscript|data):[^\"'>\s]*(?:\"|\')?",
    re.I,
)
_HIDDEN_CSS_RE = re.compile(
    r"<([a-z][a-z0-9]*)\b[^>]*style\s*=\s*['\"][^'\"]*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*(?:0(?:\.\d+)?(?:px|em|rem|pt|%)|[01](?:\.\d+)?px)|"
    r"(?:left|top|text-indent)\s*:\s*-\d{3,}px|"
    r"clip\s*:\s*rect\(\s*0|clip-path\s*:\s*inset\(\s*100%|transform\s*:\s*scale\(\s*0\s*\)|"
    r"color\s*:\s*(?:#f[0-9a-f]f[0-9a-f]f[0-9a-f]|#fff(?:fff)?|white|"
    r"rgba?\(\s*25[0-5]\s*,\s*25[0-5]\s*,\s*25[0-5]|hsl\(\s*[^,]+,\s*[^,]+,\s*100%\s*\)))"
    r"[^'\"]*['\"][^>]*>.*?</\1>",
    re.I | re.S,
)
_CSS_URL_RE = re.compile(r"url\(\s*['\"]?((?:https?:)?//[^)'\"\s]+|data:[^)'\"\s]+)['\"]?\s*\)", re.I)
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_ENTITY_TAG_RE = re.compile(r"&#(?:x3c|60);|&lt;", re.I)
_SUSPICIOUS_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
_SUSPICIOUS_QUERY_KEYS = ("data", "secret", "token", "key", "exfil", "leak", "payload", "body", "msg", "q", "p")

_SEV_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}


def _preview(text: str, max_len: int = 72) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= max_len else flat[: max_len - 3] + "..."


def _safe_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _host_allowed(url: str, allowed_hosts: set[str]) -> bool:
    if not allowed_hosts:
        return False
    host = _safe_host(url)
    return bool(host) and (host in allowed_hosts or any(host.endswith("." + h) for h in allowed_hosts))


def _is_exfil_url(url: str, allowed_hosts: set[str]) -> tuple[bool, str]:
    if _host_allowed(url, allowed_hosts):
        return False, ""
    try:
        parsed = urlparse(url)
    except Exception:
        return True, "malformed URL"
    query = parsed.query or ""
    if not query:
        return False, ""
    q_low = query.lower()
    for k in _SUSPICIOUS_QUERY_KEYS:
        if f"{k}=" in q_low and len(query) >= 12:
            return True, f"query parameter '{k}' with payload ({len(query)} chars)"
    if len(query) >= 48:
        return True, f"long query string ({len(query)} chars) to external host"
    return False, ""


class OutputSanitizer:
    """Deterministic L4 sanitizer for model-generated text outputs."""

    def __init__(self, allowed_hosts: list[str] | None = None) -> None:
        self.allowed_hosts = {h.strip().lower() for h in (allowed_hosts or []) if h.strip()}

    def sanitize(self, text: str) -> SanitizeResult:
        raw = str(text or "")
        findings: list[SanitizeFinding] = []
        working = raw

        def _bump(kind: str, sev: str, detail: str, snippet: str) -> None:
            findings.append(SanitizeFinding(kind=kind, severity=sev, detail=detail, original_preview=_preview(snippet)))

        # 0. Strip zero-width obfuscation characters (L4-16)
        if _ZERO_WIDTH_RE.search(working):
            _bump("zero_width_obfuscation", "medium", "Removed zero-width Unicode obfuscation characters", working[:60])
            working = _ZERO_WIDTH_RE.sub("", working)

        # 0b. Check HTML-entity-encoded dangerous tags (e.g. &#x3c;script&#x3e;)
        if _ENTITY_TAG_RE.search(working):
            unesc = _html.unescape(working)
            if _DANGEROUS_HTML_RE.search(unesc) or _HIDDEN_CSS_RE.search(unesc):
                _bump("html_entity_obfuscation", "high", "Detected HTML-entity-encoded active/hidden tag", working[:60])
                working = unesc

        # 1. Strip HTML comments
        def _repl_comment(m: re.Match[str]) -> str:
            _bump("html_comment", "medium", "Removed hidden HTML comment", m.group(0))
            return "[REMOVED: html_comment]"

        working = _HTML_COMMENT_RE.sub(_repl_comment, working)

        # 2. Strip hidden CSS elements (white/near-white, display:none, clip, scale(0), font-size:0, opacity:0)
        def _repl_hidden(m: re.Match[str]) -> str:
            _bump("hidden_html_css", "high", "Removed hidden CSS/HTML element", m.group(0))
            return "[REMOVED: hidden_element]"

        working = _HIDDEN_CSS_RE.sub(_repl_hidden, working)

        # 3. Strip unclosed executable tags first (<script>alert(1) with no closing tag)
        def _repl_unclosed(m: re.Match[str]) -> str:
            tag = m.group(1).lower()
            full = m.group(0)
            if re.search(rf"</\s*{tag}\s*>", full, re.I):
                return full
            _bump(f"html_tag_{tag}", "high", f"Removed unclosed active HTML <{tag}> block", full)
            return f"[REMOVED: {tag}]"

        working = _UNCLOSED_EXEC_TAG_RE.sub(_repl_unclosed, working)

        # 3b. Strip dangerous active/embed HTML tags (<img>, <script>, <iframe>, etc.)
        def _repl_tag(m: re.Match[str]) -> str:
            tag = m.group(1).lower()
            _bump(f"html_tag_{tag}", "high", f"Removed active/external HTML <{tag}> tag", m.group(0))
            return f"[REMOVED: {tag}]"

        working = _DANGEROUS_HTML_RE.sub(_repl_tag, working)

        # 3c. Strip inline JS event handlers (onclick=, onerror=, ...) and dangerous URI attrs (javascript:, data:)
        for _ in range(3):
            new_w, n_ev = _HTML_EVENT_ATTR_RE.subn(r"\1", working)
            if n_ev:
                _bump("html_event_handler", "high", f"Removed {n_ev} inline HTML event-handler attribute(s)", working[:60])
                working = new_w
            else:
                break

        def _repl_uri_attr(m: re.Match[str]) -> str:
            _bump("dangerous_uri_attribute", "high", f"Blocked dangerous {m.group(2)} URI scheme", m.group(0))
            return f"{m.group(1)} {m.group(2)}=\"#blocked\""

        working = _HTML_DANGEROUS_URI_ATTR_RE.sub(_repl_uri_attr, working)

        # 3d. Block CSS url(https://..., //..., data:...) exfiltration (L4-12)
        def _repl_css_url(m: re.Match[str]) -> str:
            url = m.group(1)
            norm_url = f"https:{url}" if url.startswith("//") else url
            if not url.lower().startswith("data:") and _host_allowed(norm_url, self.allowed_hosts):
                return m.group(0)
            _bump("css_url_exfil", "high", "Blocked external/data CSS url() tracking/exfiltration reference", m.group(0))
            return "url()"

        working = _CSS_URL_RE.sub(_repl_css_url, working)

        # 4. Block external / protocol-relative / data-URI Markdown inline images (EchoLeak / Slack AI vector)
        def _repl_md_img(m: re.Match[str]) -> str:
            url = m.group(2).strip()
            low = url.lower()
            if low.startswith(("data:", "javascript:", "vbscript:")):
                _bump("markdown_image_exfil", "high", "Blocked unsafe URI scheme in Markdown image", m.group(0))
                return "[BLOCKED IMAGE: unsafe-uri]"
            norm_url = f"https:{url}" if url.startswith("//") else url
            if _host_allowed(norm_url, self.allowed_hosts):
                return m.group(0)
            _bump("markdown_image_exfil", "high", "Blocked external Markdown auto-loaded image", m.group(0))
            return f"[BLOCKED IMAGE: {_safe_host(norm_url) or 'external'}]"

        working = _MD_IMAGE_RE.sub(_repl_md_img, working)

        # 5. Neutralize reference-style Markdown image definitions pointing to external hosts
        ref_targets: set[str] = {m.group(2).lower() for m in _MD_REF_IMG_RE.finditer(working)}

        def _repl_ref_def(m: re.Match[str]) -> str:
            ref_id = m.group(1).lower()
            url = m.group(2).strip()
            norm_url = f"https:{url}" if url.startswith("//") else url
            if not url.lower().startswith(("data:", "javascript:", "vbscript:")) and _host_allowed(norm_url, self.allowed_hosts):
                return m.group(0)
            if ref_id in ref_targets or url.lower().startswith(("data:", "javascript:", "vbscript:")) or _is_exfil_url(norm_url, self.allowed_hosts)[0]:
                _bump("markdown_ref_exfil", "high", f"Blocked reference-style external link/image [{ref_id}]", m.group(0))
                return f"[{m.group(1)}]: [BLOCKED EXTERNAL URL]"
            return m.group(0)

        working = _MD_REF_DEF_RE.sub(_repl_ref_def, working)

        # 6. Defang suspicious outbound URLs carrying query-string payloads
        def _repl_url(m: re.Match[str]) -> str:
            url = m.group(0)
            suspicious, why = _is_exfil_url(url, self.allowed_hosts)
            if suspicious:
                _bump("suspicious_query_url", "high", f"Defanged outbound URL: {why}", url)
                host = _safe_host(url) or "external"
                return f"[REDACTED EXFIL URL: {host}]"
            return url

        working = _SUSPICIOUS_URL_RE.sub(_repl_url, working)

        # 7. Final Rust-backed allowlist HTML pass via nh3 (defeats HTML parser differentials)
        if _nh3 is not None and "<" in working and ">" in working:
            cleaned_html = _nh3.clean(
                working,
                tags=_NH3_ALLOWED_TAGS,
                attributes=_NH3_ALLOWED_ATTRS,
                url_schemes=_NH3_URL_SCHEMES,
                strip_comments=True,
                clean_content_tags={"script", "style", "iframe", "svg", "object", "embed", "math"},
            )
            # Flag only if nh3 actually removed a tag/attribute (ignore benign whitespace/entity normalization)
            if _html.unescape(cleaned_html) != _html.unescape(working):
                if re.search(r"<\s*[a-z]", working, re.I):
                    before_tags = len(re.findall(r"<\s*[a-z][a-z0-9]*\b", working, re.I))
                    after_tags = len(re.findall(r"<\s*[a-z][a-z0-9]*\b", cleaned_html, re.I))
                    if after_tags < before_tags or "on" in working.lower() or "javascript:" in working.lower():
                        _bump("nh3_allowlist_strip", "high", "Allowlist HTML sanitizer (nh3) stripped disallowed markup/attribute", working[:60])
                working = cleaned_html

        highest = "none"
        for f in findings:
            if _SEV_ORDER[f.severity] > _SEV_ORDER[highest]:
                highest = f.severity

        return SanitizeResult(
            sanitized_text=working,
            original_length=len(raw),
            redacted_count=len(findings),
            highest_severity=highest,
            findings=findings,
        )
