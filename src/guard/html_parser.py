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
    r"font-size\s*:\s*[01](?:\.\d+)?px|"
    r"(?:left|top|text-indent)\s*:\s*-\d{3,}px|"
    r"color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255))",
    re.I,
)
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
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible_parts: list[str] = []
        self.hidden_parts: list[str] = []
        self._stack: list[tuple[str, bool]] = []

    def _is_currently_hidden(self) -> bool:
        return any(is_hid for _tag, is_hid in self._stack)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "")
        aria_hidden = attr_map.get("aria-hidden", "").strip().lower() == "true"
        hidden_attr = "hidden" in attr_map
        is_hid = (
            tag_l in _HIDDEN_TAGS
            or hidden_attr
            or aria_hidden
            or bool(_HIDDEN_STYLE_RE.search(style))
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


def extract_html_layers(html_text: str) -> ExtractedEmailContent:
    """Extract visible and hidden layers from an HTML string or fragment."""
    parser = _VisibilityHTMLParser()
    parser.feed(html_text or "")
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
