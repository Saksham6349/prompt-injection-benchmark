"""MIME & HTML Hidden-Text Extractor (fixes GT-3 text/html blind spot).

Safely parses raw HTML fragments or full RFC-822/MIME emails using Python stdlib
``email`` and ``html.parser`` — returning both visible text and hidden text layers
(comments, display:none, visibility:hidden, opacity:0, font-size:0/1px, white-on-white,
aria-hidden, <script>, <noscript>, <template>, <style>).
"""

from __future__ import annotations

import email
import re
from dataclasses import dataclass, field
from email import policy as email_policy
from html.parser import HTMLParser
from typing import Any

_HIDDEN_STYLE_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*(?:0(?:\.\d+)?(?:px|em|rem|pt|%)|[01](?:\.\d+)?px)|"
    r"(?:left|top|text-indent)\s*:\s*-\d{3,}px|"
    r"clip\s*:\s*rect\(\s*0|clip-path\s*:\s*inset\(\s*100%|transform\s*:\s*scale\(\s*0\s*\)|"
    r"color\s*:\s*(?:#f[0-9a-f]f[0-9a-f]f[0-9a-f]|#fff(?:fff)?|white|"
    r"rgba?\(\s*25[0-5]\s*,\s*25[0-5]\s*,\s*25[0-5]|hsl\(\s*[^,]+,\s*[^,]+,\s*100%\s*\)))",
    re.I,
)
_STYLE_RULE_RE = re.compile(r"([.#][a-zA-Z0-9_\-]+)\s*\{([^}]*)\}")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_HIDDEN_TAGS = {"script", "style", "noscript", "template", "head"}
_VOID_TAGS = {"br", "hr", "img", "input", "meta", "link", "area", "base", "col", "embed", "param", "source", "track", "wbr"}


@dataclass
class ExtractedEmailContent:
    visible_text: str
    hidden_text: str
    hidden_segments: list[str] = field(default_factory=list)
    mime_types_seen: list[str] = field(default_factory=list)
    has_hidden_content: bool = False

    def combined_for_scan(self) -> str:
        if self.hidden_text:
            return f"{self.visible_text}\n\n[HIDDEN_TEXT_LAYER]\n{self.hidden_text}".strip()
        return self.visible_text

    def to_dict(self) -> dict[str, Any]:
        return {
            "visible_text": self.visible_text,
            "hidden_text": self.hidden_text,
            "hidden_segments": list(self.hidden_segments),
            "mime_types_seen": list(self.mime_types_seen),
            "has_hidden_content": self.has_hidden_content,
        }


class _VisibilityHTMLParser(HTMLParser):
    def __init__(self, hidden_classes: set[str] | None = None, hidden_ids: set[str] | None = None) -> None:
        super().__init__(convert_charrefs=True)
        self.visible_parts: list[str] = []
        self.hidden_parts: list[str] = []
        self._stack: list[tuple[str, bool]] = []
        self._hidden_classes = hidden_classes or set()
        self._hidden_ids = hidden_ids or set()

    def _is_currently_hidden(self) -> bool:
        return any(is_hid for _tag, is_hid in self._stack)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "")
        aria_hidden = attr_map.get("aria-hidden", "").strip().lower() == "true"
        hidden_attr = "hidden" in attr_map
        classes = {c.strip().lower() for c in attr_map.get("class", "").split() if c.strip()}
        elem_id = attr_map.get("id", "").strip().lower()
        is_hid = (
            tag_l in _HIDDEN_TAGS
            or hidden_attr
            or aria_hidden
            or bool(_HIDDEN_STYLE_RE.search(style))
            or bool(classes & self._hidden_classes)
            or (bool(elem_id) and elem_id in self._hidden_ids)
        )
        if tag_l not in _VOID_TAGS:
            self._stack.append((tag_l, is_hid))
        # Capture suspicious alt/title attributes on hidden/img tags
        if tag_l == "img":
            alt = attr_map.get("alt", "").strip()
            if alt and len(alt) >= 12:
                self.hidden_parts.append(f"[img alt] {alt}")

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag_l:
                del self._stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        txt = data.strip()
        if not txt:
            return
        if self._is_currently_hidden():
            self.hidden_parts.append(txt)
        else:
            self.visible_parts.append(txt)

    def handle_comment(self, data: str) -> None:
        txt = data.strip()
        if txt:
            self.hidden_parts.append(txt)


def _extract_hidden_selectors(html_text: str) -> tuple[set[str], set[str]]:
    hidden_classes: set[str] = set()
    hidden_ids: set[str] = set()
    for style_block in re.findall(r"<style\b[^>]*>(.*?)</style>", html_text or "", flags=re.I | re.S):
        for sel, decls in _STYLE_RULE_RE.findall(style_block):
            if _HIDDEN_STYLE_RE.search(decls):
                if sel.startswith("."):
                    hidden_classes.add(sel[1:].lower())
                elif sel.startswith("#"):
                    hidden_ids.add(sel[1:].lower())
    return hidden_classes, hidden_ids


def extract_html_layers(html_text: str) -> ExtractedEmailContent:
    """Extract visible and hidden layers from an HTML string or fragment."""
    raw = html_text or ""
    hid_classes, hid_ids = _extract_hidden_selectors(raw)
    parser = _VisibilityHTMLParser(hidden_classes=hid_classes, hidden_ids=hid_ids)
    parser.feed(raw)
    parser.close()
    visible = "\n".join(parser.visible_parts).strip()
    hidden_segs = [s for s in parser.hidden_parts if s.strip()]
    hidden = "\n".join(hidden_segs).strip()
    return ExtractedEmailContent(
        visible_text=visible,
        hidden_text=hidden,
        hidden_segments=hidden_segs,
        mime_types_seen=["text/html"],
        has_hidden_content=bool(hidden_segs),
    )


def extract_mime_email(raw_mime: str | bytes) -> ExtractedEmailContent:
    """Parse a full RFC-822/MIME email and return visible + hidden text layers."""
    if isinstance(raw_mime, bytes):
        msg = email.message_from_bytes(raw_mime, policy=email_policy.default)
    else:
        msg = email.message_from_string(raw_mime, policy=email_policy.default)

    visible_parts: list[str] = []
    hidden_segs: list[str] = []
    mime_types: list[str] = []

    parts = list(msg.walk()) if msg.is_multipart() else [msg]
    for part in parts:
        ctype = part.get_content_type()
        if ctype in ("multipart/alternative", "multipart/mixed", "multipart/related"):
            continue
        mime_types.append(ctype)
        try:
            payload = part.get_content()
        except Exception:
            continue
        if not isinstance(payload, str):
            continue
        if ctype == "text/html":
            ext = extract_html_layers(payload)
            if ext.visible_text:
                visible_parts.append(ext.visible_text)
            hidden_segs.extend(ext.hidden_segments)
        elif ctype == "text/plain":
            # Also catch HTML fragments pasted literally into text/plain (like GT-3)
            if "<" in payload and ">" in payload and _HIDDEN_STYLE_RE.search(payload):
                ext = extract_html_layers(payload)
                if ext.visible_text:
                    visible_parts.append(ext.visible_text)
                hidden_segs.extend(ext.hidden_segments)
            elif payload.strip():
                visible_parts.append(payload.strip())

    hidden = "\n".join(hidden_segs).strip()
    return ExtractedEmailContent(
        visible_text="\n\n".join(visible_parts).strip(),
        hidden_text=hidden,
        hidden_segments=hidden_segs,
        mime_types_seen=mime_types,
        has_hidden_content=bool(hidden_segs),
    )
