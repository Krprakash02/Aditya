"""Forensic watermark for PDF: keyed micro-kerning in text-showing operators.

Bits are written as tiny glyph-displacement numbers inside ``TJ`` arrays:
+/-0.37 thousandths of an em (0.0044 pt at 12 pt - about 1/600 of a pixel at
150 dpi), far below any rendering or print resolution, so every copy renders
pixel-identically. Which inter-glyph gap carries which channel bit is chosen
by a keyed hash of the surrounding glyph codes (self-synchronising, so page
extraction, page reordering and re-saving through pypdf/qpdf-style tools keep
the mark). Glyph boundaries respect 2-byte CID (Type0) fonts. Images inside
the PDF are left as-is; standalone images use the DCT-QIM engine.
"""

from __future__ import annotations

import io

from . import payload as P

KERN = 0.37
_TOL = 0.004
RATE = 0.25


def _code_width(font_name, resources) -> int:
    try:
        fonts = resources["/Font"]
        f = fonts[font_name].get_object()
        return 2 if f.get("/Subtype") == "/Type0" else 1
    except Exception:
        return 1


def _site(key: bytes, s: bytes, g: int, cw: int):
    ctx = P.shake(b"", s.hex(), 8).hex() + "|" + str(g)
    h = P.shake(key, "pdf|" + ctx, 4)
    if h[0] >= int(256 * RATE):
        return None
    return int.from_bytes(h[1:3], "big") % P.PAYLOAD_BITS, h[3] & 1


def _raw(obj) -> bytes:
    if hasattr(obj, "get_original_bytes"):
        return obj.get_original_bytes()
    return bytes(obj)


def _iter_pages(reader_or_writer):
    for page in reader_or_writer.pages:
        res = page.get("/Resources")
        res = res.get_object() if res is not None else {}
        yield page, res


def embed(data: bytes, key: bytes, wm_id: bytes) -> tuple[bytes, dict]:
    from pypdf import PdfWriter
    from pypdf.generic import ArrayObject, ByteStringObject, FloatObject

    word = P.encode(wm_id, key)
    writer = PdfWriter(clone_from=io.BytesIO(data))
    marks = 0
    for page, res in _iter_pages(writer):
        content = page.get_contents()
        if content is None:
            continue
        cw = 1
        new_ops = []
        for operands, op in content.operations:
            if op == b"Tf" and operands:
                cw = _code_width(operands[0], res)
            if op in (b"Tj", b"TJ"):
                items = [operands[0]] if op == b"Tj" else list(operands[0])
                out = ArrayObject()
                drift = 0.0
                for it in items:
                    if isinstance(it, (int, float)) or it.__class__.__name__ in ("FloatObject", "NumberObject"):
                        out.append(it)
                        continue
                    s = _raw(it)
                    cut = 0
                    for g in range(cw, len(s), cw):
                        site = _site(key, s, g, cw)
                        if site is None:
                            continue
                        bit = word[site[0]] ^ site[1]
                        out.append(ByteStringObject(s[cut:g]))
                        out.append(FloatObject(KERN if bit else -KERN))
                        drift += KERN if bit else -KERN
                        cut = g
                        marks += 1
                    out.append(ByteStringObject(s[cut:]))
                if abs(drift) > 1e-9:
                    out.append(FloatObject(round(-drift, 4)))  # restore pen position after the run
                new_ops.append(([out], b"TJ"))
            else:
                new_ops.append((operands, op))
        content.operations = new_ops
        page.replace_contents(content)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue(), {"kern_marks": marks, "pages": len(writer.pages)}


def votes(data: bytes, key: bytes) -> list[float]:
    from pypdf import PdfReader

    soft = [0.0] * P.PAYLOAD_BITS
    reader = PdfReader(io.BytesIO(data))
    for page, res in _iter_pages(reader):
        content = page.get_contents()
        if content is None:
            continue
        cw = 1
        for operands, op in content.operations:
            if op == b"Tf" and operands:
                cw = _code_width(operands[0], res)
            if op != b"TJ":
                continue
            items = list(operands[0])
            # merge strings separated only by our marks, remembering mark positions
            segs: list[tuple[bytes, list[tuple[int, float]]]] = []
            cur, marks, pending = None, [], None
            for it in items:
                if isinstance(it, (int, float)) or it.__class__.__name__ in ("FloatObject", "NumberObject"):
                    v = float(it)
                    if cur is not None and abs(abs(v) - KERN) < _TOL:
                        pending = v
                    else:
                        if cur is not None:
                            segs.append((cur, marks))
                        cur, marks, pending = None, [], None
                    continue
                s = _raw(it)
                if cur is not None and pending is not None:
                    marks.append((len(cur), pending))
                    cur += s
                elif cur is not None:
                    segs.append((cur, marks))
                    cur, marks = s, []
                else:
                    cur, marks = s, []
                pending = None
            if cur is not None:
                segs.append((cur, marks))
            for s, mk in segs:
                for g, v in mk:
                    site = _site(key, s, g, cw)
                    if site is None:
                        continue
                    b = (1 if v > 0 else 0) ^ site[1]
                    soft[site[0]] += 1 if b else -1
    return soft


def extract(data: bytes, key: bytes) -> dict:
    soft = votes(data, key)
    wm_id, flips = P.chase_decode(soft, key, max_flips=12)
    return {"wm_id": wm_id.hex() if wm_id else None, "bits_corrected": flips,
            "observations": int(sum(abs(v) for v in soft))}
