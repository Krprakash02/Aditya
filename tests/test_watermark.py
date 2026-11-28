import io
import os

import numpy as np
import pytest
from PIL import Image, ImageFilter

from pqtrace import watermark as WM
from pqtrace.watermark import payload as P
from pqtrace.watermark.image import ImageWatermarker, psnr
from pqtrace.watermark.text import TextWatermarker, strip_invisible, to_skeleton

KEY = bytes(range(32))


def visible(s: str) -> str:
    return "\n".join(l.rstrip() for l in to_skeleton(strip_invisible(s)).split("\n"))


# ---------------------------------------------------------------- payload
def test_payload_roundtrip_and_chase():
    wid = os.urandom(8)
    word = P.encode(wid, KEY)
    assert P.decode(word, KEY) == wid
    soft = [1.0 if b else -1.0 for b in word]
    for i in (3, 40, 77):  # three errors with low confidence
        soft[i] = -soft[i] * 0.1
    for i in (10, 11):  # two erasures
        soft[i] = 0.0
    assert P.chase_decode(soft, KEY)[0] == wid
    assert P.commitment("ab" * 16, wid) != P.commitment("cd" * 16, wid)


# ------------------------------------------------------------------- text
def test_text_copies_visually_identical_but_distinct(memo_text):
    wm = TextWatermarker(KEY)
    a, _ = wm.embed(memo_text, b"A" * 8)
    b, _ = wm.embed(memo_text, b"B" * 8)
    assert a != b
    assert visible(a) == visible(b) == visible(memo_text)
    assert wm.extract(a).wm_id == b"A" * 8 and wm.extract(b).wm_id == b"B" * 8


@pytest.mark.parametrize("attack", ["strip_zw", "skeleton", "rstrip", "excerpt", "strip_zw_excerpt", "reflow"])
def test_text_survives_single_layer_attacks(memo_text, attack):
    wm = TextWatermarker(KEY)
    wid = os.urandom(8)
    m, _ = wm.embed(memo_text, wid)
    leak = {
        "strip_zw": lambda: strip_invisible(m),
        "skeleton": lambda: to_skeleton(m),
        "rstrip": lambda: "\n".join(l.rstrip() for l in m.split("\n")),
        "excerpt": lambda: m[len(m) // 3 : len(m) // 3 + 600],
        "strip_zw_excerpt": lambda: strip_invisible(m)[200:2600],
        "reflow": lambda: " ".join(m.split(" ")),  # identity on spaces; keeps frames
    }[attack]()
    assert wm.extract(leak).wm_id == wid


def test_text_unmarked_and_fully_sanitised_give_no_false_positive(memo_text):
    wm = TextWatermarker(KEY)
    assert wm.extract(memo_text).wm_id is None
    m, _ = wm.embed(memo_text, os.urandom(8))
    assert wm.extract(to_skeleton(strip_invisible(m))).wm_id is None
    assert TextWatermarker(os.urandom(32)).extract(m).wm_id is None  # wrong org key


def test_text_does_not_touch_cyrillic_words():
    wm = TextWatermarker(KEY)
    ru = "Привет мир, это сор и кот. Совершенно секретно."
    for _ in range(10):
        m, _ = wm.embed(ru, os.urandom(8))
        assert [c for c in m if c.isalpha()] == [c for c in ru if c.isalpha()]
        assert strip_invisible(m).rstrip() == ru


def test_text_remarking_replaces_previous_mark(memo_text):
    wm = TextWatermarker(KEY)
    a, _ = wm.embed(memo_text, b"A" * 8)
    b, _ = wm.embed(a, b"B" * 8)
    assert wm.extract(b).wm_id == b"B" * 8


# ------------------------------------------------------------------ image
def _photo(w=512, h=384, seed=3):
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:h, 0:w]
    base = np.stack([128 + 60 * np.sin(x / 37.0), 100 + 50 * np.cos((x + y) / 51.0), 140 + 40 * np.sin(y / 19.0)], -1)
    base += rng.normal(0, 12, base.shape)
    return Image.fromarray(np.clip(base, 0, 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(1.2))


def _png(img, fmt="PNG", **kw):
    b = io.BytesIO()
    img.save(b, format=fmt, **kw)
    return b.getvalue()


@pytest.fixture(scope="module")
def marked_photo():
    wm = ImageWatermarker(KEY)
    wid = os.urandom(8)
    orig = _photo()
    data, stats = wm.embed_bytes(_png(orig), wid)
    return wm, wid, orig, Image.open(io.BytesIO(data)).convert("RGB"), stats


def test_image_quality(marked_photo):
    _, _, orig, marked, stats = marked_photo
    assert stats["psnr_db"] > 40
    assert psnr(np.array(orig), np.array(marked)) > 40


@pytest.mark.parametrize("attack", ["png", "jpeg75", "jpeg50", "crop", "crop_jpeg", "noise", "brightness", "rescale"])
def test_image_robustness(marked_photo, attack):
    wm, wid, _, m, _ = marked_photo
    W, H = m.size
    rng = np.random.default_rng(1)
    leak = {
        "png": lambda: _png(m),
        "jpeg75": lambda: _png(m, "JPEG", quality=75),
        "jpeg50": lambda: _png(m, "JPEG", quality=50),
        "crop": lambda: _png(m.crop((29, 43, W - 11, H - 30))),
        "crop_jpeg": lambda: _png(m.crop((13, 5, W - 60, H - 47)), "JPEG", quality=80),
        "noise": lambda: _png(Image.fromarray(np.clip(np.array(m) + rng.normal(0, 3, (H, W, 3)), 0, 255).astype(np.uint8))),
        "brightness": lambda: _png(Image.fromarray(np.clip(np.array(m).astype(int) + 12, 0, 255).astype(np.uint8))),
        "rescale": lambda: _png(m.resize((int(W * 0.7), int(H * 0.7)), Image.LANCZOS), "JPEG", quality=85),
    }[attack]()
    assert wm.extract_bytes(leak, size_hints=[(W, H)]).wm_id == wid


def test_image_unmarked_no_false_positive():
    assert ImageWatermarker(KEY).extract_bytes(_png(_photo(seed=9))).wm_id is None


# -------------------------------------------------------- docx / pdf / api
def test_docx_roundtrip_and_copy_paste(memo_text):
    docx = pytest.importorskip("docx")
    from pqtrace.watermark import docx as D

    d = docx.Document()
    for para in memo_text.split("\n\n"):
        p = d.add_paragraph(para[: len(para) // 2])
        p.add_run(para[len(para) // 2 :]).bold = True
    b = io.BytesIO()
    d.save(b)
    wid = os.urandom(8)
    marked, _ = WM.embed(b.getvalue(), "docx", wid, KEY)
    assert WM.extract(marked, KEY)["wm_id"] == wid.hex()
    assert visible(D.document_text(marked)) == visible(D.document_text(b.getvalue()))
    assert docx.Document(io.BytesIO(marked)).paragraphs[0].runs[1].bold
    assert TextWatermarker(KEY).extract(D.document_text(marked)).wm_id == wid  # pasted as plain text


def test_pdf_roundtrip_page_extraction():
    pytest.importorskip("pypdf")
    canvas = pytest.importorskip("reportlab.pdfgen.canvas")
    from pypdf import PdfReader, PdfWriter

    b = io.BytesIO()
    c = canvas.Canvas(b)
    for page in range(2):
        for i in range(35):
            c.drawString(40, 800 - 20 * i, f"Page {page} line {i}: restricted annex with budget lines and carrier rates.")
        c.showPage()
    c.save()
    wid = os.urandom(8)
    marked, stats = WM.embed(b.getvalue(), "pdf", wid, KEY)
    assert stats["kern_marks"] > 100
    assert WM.extract(marked, KEY)["wm_id"] == wid.hex()
    r = PdfReader(io.BytesIO(marked))
    w = PdfWriter()
    w.add_page(r.pages[1])
    out = io.BytesIO()
    w.write(out)
    assert WM.extract(out.getvalue(), KEY)["wm_id"] == wid.hex()
    assert WM.extract(b.getvalue(), KEY)["wm_id"] is None


def test_media_detection():
    assert WM.detect_media(b"\x89PNG\r\n") == "image"
    assert WM.detect_media(b"%PDF-1.7") == "pdf"
    assert WM.detect_media("héllo".encode()) == "text"
    assert WM.detect_media(b"\x00\x01\x02") == "binary"
