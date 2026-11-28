"""Simulate how an insider might launder a copy before leaking it.

    leak.py text-excerpt  <in> <out>   strip all zero-width/format chars, keep a ~2.5 KB excerpt
    leak.py docx-to-text  <in> <out>   copy-paste the DOCX body into a .txt file
    leak.py screenshot    <in> <out>   rescale to 80% and re-encode as JPEG quality 70
    leak.py crop-jpeg     <in> <out>   crop 7% off two edges and save as JPEG quality 75
    leak.py pdf-page      <in> <out>   extract page 1 into a new PDF and drop metadata
"""

import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

mode, src, dst = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
data = src.read_bytes()
if mode == "text-excerpt":
    from pqtrace.watermark.text import strip_invisible

    t = strip_invisible(data.decode("utf-8"))
    dst.write_text(t[len(t) // 5 : len(t) // 5 + 2500], encoding="utf-8")
elif mode == "docx-to-text":
    from pqtrace.watermark.docx import document_text

    dst.write_text(document_text(data), encoding="utf-8")
elif mode in ("screenshot", "crop-jpeg"):
    from PIL import Image

    im = Image.open(io.BytesIO(data)).convert("RGB")
    w, h = im.size
    if mode == "screenshot":
        im = im.resize((int(w * 0.8), int(h * 0.8)), Image.BICUBIC)
        im.save(dst, format="JPEG", quality=70)
    else:
        im.crop((int(w * 0.07), int(h * 0.07), w, h)).save(dst, format="JPEG", quality=75)
elif mode == "pdf-page":
    from pypdf import PdfReader, PdfWriter

    r = PdfReader(io.BytesIO(data))
    wr = PdfWriter()
    wr.add_page(r.pages[0])
    with open(dst, "wb") as f:
        wr.write(f)
else:
    raise SystemExit(__doc__)
print(f"[leaker] {mode}: {src.name} -> {dst.name} ({dst.stat().st_size} bytes)")
