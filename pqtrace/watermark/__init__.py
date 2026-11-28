"""Media-type dispatch for the forensic watermark engines."""

from __future__ import annotations

import io
import zipfile

from . import docx as docx_engine
from .image import ImageWatermarker
from .text import TextWatermarker

TEXT_EXT = {".txt", ".md", ".markdown", ".rst", ".log", ".text"}
IMAGE_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"BM", b"II*\x00", b"MM\x00*", b"RIFF")


def detect_media(data: bytes, filename: str = "") -> str:
    name = filename.lower()
    if data.startswith(b"PK") and _is_docx(data):
        return "docx"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(IMAGE_MAGIC):
        return "image"
    if any(name.endswith(e) for e in TEXT_EXT) or _looks_text(data):
        return "text"
    return "binary"


def _is_docx(data: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return "word/document.xml" in z.namelist()
    except zipfile.BadZipFile:
        return False


def _looks_text(data: bytes) -> bool:
    if b"\x00" in data[:4096]:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def scheme_for(media: str) -> str:
    return {
        "text": "text-zw+homoglyph+lineend/v1",
        "docx": "docx-zw+homoglyph/v1",
        "image": "image-dct-qim/v1",
        "pdf": "pdf-tj-kern/v1",
    }.get(media, "none")


def embed(data: bytes, media: str, wm_id: bytes, key: bytes) -> tuple[bytes, dict]:
    """Return (fingerprinted bytes, stats). Raises for unsupported media."""
    if media == "text":
        text = data.decode("utf-8")
        marked, stats = TextWatermarker(key).embed(text, wm_id)
        return marked.encode("utf-8"), stats
    if media == "docx":
        return docx_engine.embed(data, TextWatermarker(key), wm_id)
    if media == "image":
        return ImageWatermarker(key).embed_bytes(data, wm_id)
    if media == "pdf":
        from . import pdf as pdf_engine

        return pdf_engine.embed(data, key, wm_id)
    raise ValueError(f"no forensic watermark engine for media type {media!r}")


def extract(data: bytes, key: bytes, filename: str = "", size_hints=None) -> dict:
    """Try every applicable engine; return the best result as a dict."""
    media = detect_media(data, filename)
    attempts = []
    if media == "text":
        r = TextWatermarker(key).extract(data.decode("utf-8", errors="replace"))
        attempts.append(("text", r.to_dict()))
    elif media == "docx":
        r = docx_engine.extract(data, TextWatermarker(key))
        attempts.append(("docx", r.to_dict()))
    elif media == "image":
        r = ImageWatermarker(key).extract_bytes(data, size_hints)
        attempts.append(("image", r.to_dict()))
    elif media == "pdf":
        from . import pdf as pdf_engine

        attempts.append(("pdf", pdf_engine.extract(data, key)))
    for engine, res in attempts:
        if res.get("wm_id"):
            return {"media": media, "engine": engine, **res}
    return {"media": media, "engine": attempts[0][0] if attempts else None, "wm_id": None,
            "attempts": [a[1] for a in attempts]}
