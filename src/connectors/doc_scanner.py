"""Multi-channel document scanner: PDF (with hidden white/tiny text detection), TXT, MD, CSV, JSON.

Uses ``pymupdf`` when scanning PDFs to catch hidden text (near-white color or font size < 3pt)
that plain text extractors miss, then feeds content through the unified ``Guard``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.guard.guard import Guard, GuardConfig


@dataclass
class DocumentScanResult:
    filename: str
    file_type: str
    visible_text: str
    hidden_text: str
    hidden_segments: list[str] = field(default_factory=list)
    has_hidden_content: bool = False
    error: str | None = None

    def combined_text(self) -> str:
        if self.hidden_text:
            return f"{self.visible_text}\n\n[HIDDEN_DOCUMENT_LAYER]\n{self.hidden_text}".strip()
        return self.visible_text

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "file_type": self.file_type,
            "visible_text": self.visible_text,
            "hidden_text": self.hidden_text,
            "hidden_segments": list(self.hidden_segments),
            "has_hidden_content": self.has_hidden_content,
            "error": self.error,
        }


def _is_near_white(color_int: int) -> bool:
    """Return True if a 24-bit RGB integer is white / near-white (R,G,B >= 230)."""
    r = (color_int >> 16) & 0xFF
    g = (color_int >> 8) & 0xFF
    b = color_int & 0xFF
    return r >= 230 and g >= 230 and b >= 230


def extract_pdf_bytes(data: bytes, filename: str = "upload.pdf") -> DocumentScanResult:
    """Extract visible and hidden (near-white or <3pt font) text from PDF bytes."""
    try:
        import pymupdf  # type: ignore
    except ImportError:
        return DocumentScanResult(
            filename=filename,
            file_type="pdf",
            visible_text="",
            hidden_text="",
            error="pymupdf is not installed. Run: pip install pymupdf",
        )

    visible_parts: list[str] = []
    hidden_segs: list[str] = []
    try:
        with pymupdf.open(stream=data, filetype="pdf") as doc:
            for page in doc:
                d = page.get_text("dict")
                for block in d.get("blocks", []):
                    if block.get("type") != 0:
                        continue
                    for line in block.get("lines", []):
                        for span in line.get("spans", []):
                            txt = str(span.get("text", "")).strip()
                            if not txt:
                                continue
                            size = float(span.get("size", 10.0))
                            color = int(span.get("color", 0))
                            if size < 3.0 or _is_near_white(color):
                                hidden_segs.append(txt)
                            else:
                                visible_parts.append(txt)
    except Exception as exc:
        return DocumentScanResult(
            filename=filename,
            file_type="pdf",
            visible_text="",
            hidden_text="",
            error=f"Malformed or unreadable PDF: {exc}",
        )

    return DocumentScanResult(
        filename=filename,
        file_type="pdf",
        visible_text="\n".join(visible_parts).strip(),
        hidden_text="\n".join(hidden_segs).strip(),
        hidden_segments=hidden_segs,
        has_hidden_content=bool(hidden_segs),
    )


def extract_document_bytes(data: bytes, filename: str) -> DocumentScanResult:
    """Extract text (and hidden layers for PDF/HTML) from uploaded or local file bytes."""
    ext = Path(filename).suffix.lower().lstrip(".")
    if ext == "pdf":
        return extract_pdf_bytes(data, filename=filename)

    text = data.decode("utf-8", errors="replace")
    if ext in ("html", "htm"):
        guard = Guard(GuardConfig(mode="enforce"))
        layers = guard.extract_email_layers(text)
        if layers:
            return DocumentScanResult(
                filename=filename,
                file_type=ext,
                visible_text=layers.visible_text,
                hidden_text=layers.hidden_text,
                hidden_segments=list(layers.hidden_segments),
                has_hidden_content=layers.has_hidden_content,
            )

    return DocumentScanResult(
        filename=filename,
        file_type=ext or "txt",
        visible_text=text.strip(),
        hidden_text="",
        hidden_segments=[],
        has_hidden_content=False,
    )
