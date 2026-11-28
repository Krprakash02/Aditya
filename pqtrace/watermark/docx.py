"""Forensic watermark for Office Open XML documents (.docx).

Applies the zero-width and homoglyph text layers *inside* the existing runs
(``w:t`` elements) so fonts, styles, tables, headers and footers are
untouched and the rendered document is visually identical. Because the text
layers are context-keyed per paragraph, a leak that was copy-pasted out of
Word into plain text still decodes with the plain-text extractor.
"""

from __future__ import annotations

import io

from .text import TextExtraction, TextWatermarker


def _paragraphs(doc):
    seen = set()

    def walk_container(container):
        for p in container.paragraphs:
            yield p
        for t in getattr(container, "tables", []):
            for row in t.rows:
                for cell in row.cells:
                    if id(cell._tc) in seen:
                        continue  # merged cells repeat
                    seen.add(id(cell._tc))
                    yield from walk_container(cell)

    yield from walk_container(doc)
    for section in doc.sections:
        for part in (section.header, section.footer):
            if part is not None and not part.is_linked_to_previous:
                yield from walk_container(part)


def embed(data: bytes, wm: TextWatermarker, wm_id: bytes) -> tuple[bytes, dict]:
    from docx import Document

    doc = Document(io.BytesIO(data))
    counter = 0
    changed_runs = 0
    tw = TextWatermarker(wm.key, layers=[l for l in wm.layers if l != "lineend"], zw_interval=wm.zw_interval)
    tw.hg_threshold, tw.hs_threshold = wm.hg_threshold, wm.hs_threshold
    for para in _paragraphs(doc):
        runs = list(para.runs)
        if not runs:
            continue
        texts = [r.text for r in runs]
        full = "".join(texts)
        edits, counter = tw.edits(full, wm_id, counter)
        if not edits:
            continue
        pos = 0
        for run, t in zip(runs, texts):
            new = "".join(edits.get(pos + i, c) for i, c in enumerate(t))
            if new != t:
                run.text = new
                changed_runs += 1
            pos += len(t)
    out = io.BytesIO()
    doc.save(out)
    marked = out.getvalue()
    ext = extract(marked, wm)
    if ext.wm_id != wm_id:  # tiny documents: guarantee one full frame
        doc = Document(io.BytesIO(marked))
        from .text import _frame
        from . import payload as P

        body = [p for p in _paragraphs(doc) if p.runs]
        if body:
            body[-1].runs[-1].text = body[-1].runs[-1].text + _frame(P.encode(wm_id, wm.key))
        out = io.BytesIO()
        doc.save(out)
        marked = out.getvalue()
    return marked, {"runs_modified": changed_runs}


def document_text(data: bytes) -> str:
    from docx import Document

    doc = Document(io.BytesIO(data))
    return "\n".join("".join(r.text for r in p.runs) for p in _paragraphs(doc))


def extract(data: bytes, wm: TextWatermarker) -> TextExtraction:
    return wm.extract(document_text(data))
