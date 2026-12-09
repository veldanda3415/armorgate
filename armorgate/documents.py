"""Attachments (PDFs, images, text files): decode, and extract text locally.

Model Armor can screen the raw bytes itself (byteItem). Local screeners and the
text-only main model need text, so we extract it: pypdf for PDFs, RapidOCR for
images. Both are optional imports; without them, extraction returns None and
the caller decides (screeners report an error, so the fail mode applies).
"""
from __future__ import annotations

import base64
import io
import threading
from dataclasses import dataclass, field
from typing import Literal

Kind = Literal["pdf", "image", "text", "csv", "docx"]

_MIME = {
    "application/pdf": "pdf",
    "image/png": "image", "image/jpeg": "image", "image/jpg": "image", "image/bmp": "image",
    "text/plain": "text", "text/csv": "csv",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
}
_EXT = {".pdf": "pdf", ".png": "image", ".jpg": "image", ".jpeg": "image", ".bmp": "image",
        ".txt": "text", ".csv": "csv", ".docx": "docx"}


@dataclass
class Document:
    kind: Kind
    data: bytes
    label: str = "attachment"
    _text: str | None = field(default=None, repr=False)
    _extracted: bool = field(default=False, repr=False)
    extract_error: str | None = None
    # Several screeners extract concurrently (in threads); extract exactly once.
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    @property
    def size(self) -> int:
        return len(self.data)

    def text(self) -> str | None:
        """Locally extracted text (cached, thread-safe). None if extraction isn't possible."""
        with self._lock:
            if not self._extracted:
                try:
                    self._text = extract_text(self.kind, self.data)
                except Exception as exc:  # noqa: BLE001 - report, don't raise
                    self.extract_error = f"{type(exc).__name__}: {exc}"
                    self._text = None
                self._extracted = True
            return self._text


def kind_from(mime: str | None = None, filename: str | None = None) -> Kind | None:
    if mime and mime.lower() in _MIME:
        return _MIME[mime.lower()]  # type: ignore[return-value]
    if filename:
        for ext, k in _EXT.items():
            if filename.lower().endswith(ext):
                return k  # type: ignore[return-value]
    return None


def from_data_url(url: str, filename: str | None = None) -> Document | None:
    """Parse `data:<mime>;base64,<data>`. Returns None for remote URLs (not fetched)."""
    if not url.startswith("data:") or "," not in url:
        return None
    header, b64 = url.split(",", 1)
    mime = header[5:].split(";")[0]
    kind = kind_from(mime, filename)
    if kind is None:
        return None
    return Document(kind=kind, data=base64.b64decode(b64), label=filename or mime)


def extract_text(kind: str, data: bytes) -> str | None:
    if kind in ("text", "csv"):
        return data.decode("utf-8", errors="replace")
    if kind == "pdf":
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        text = "\n".join((page.extract_text() or "") for page in reader.pages).strip()
        if text:
            return text
        # No text layer (a scan): OCR the embedded images. Without OCR, say so
        # (None) rather than return "" — an empty string would screen as clean.
        ocr_parts = []
        for page in reader.pages:
            for img in page.images:
                t = _ocr(img.data)
                if t is None:
                    return None
                ocr_parts.append(t)
        return "\n".join(ocr_parts).strip()
    if kind == "image":
        return _ocr(data)
    return None


_ocr_engine = None


def _ocr(data: bytes) -> str | None:
    global _ocr_engine
    try:
        from rapidocr import RapidOCR
    except ImportError:
        return None
    if _ocr_engine is None:
        _ocr_engine = RapidOCR()
    result = _ocr_engine(data)
    return "\n".join(result.txts or ()) if result is not None else ""
