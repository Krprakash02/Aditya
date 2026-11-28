"""Show that recipients' copies are visually identical but forensically distinct.

    compare_copies.py <original> <copy-a> <copy-b> [...]
"""

import hashlib
import io
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pqtrace.watermark import detect_media  # noqa: E402

orig, copies = Path(sys.argv[1]), [Path(p) for p in sys.argv[2:]]
od = orig.read_bytes()
media = detect_media(od, orig.name)
print(f"{orig.name} ({media})")
for c in copies:
    cd = c.read_bytes()
    line = f"  {c.parent.name:<6} sha3={hashlib.sha3_256(cd).hexdigest()[:16]}"
    if media in ("text", "docx"):
        from pqtrace.watermark.text import strip_invisible, to_skeleton

        if media == "docx":
            from pqtrace.watermark.docx import document_text

            ot, ct = document_text(od), document_text(cd)
        else:
            ot, ct = od.decode(), cd.decode()
        norm = lambda s: "\n".join(l.rstrip() for l in s.split("\n"))  # noqa: E731
        same = norm(to_skeleton(strip_invisible(ct))) == norm(ot)
        diff = sum(1 for a, b in zip(ct, ot) if a != b)
        line += f"  rendered text identical={same}  invisible code points changed={abs(len(ct) - len(ot)) + diff}"
    elif media == "image":
        import numpy as np
        from PIL import Image

        from pqtrace.watermark.image import psnr

        a = np.array(Image.open(io.BytesIO(od)).convert("RGB"))
        b = np.array(Image.open(io.BytesIO(cd)).convert("RGB"))
        line += f"  PSNR vs original={psnr(a, b):.1f} dB  max pixel delta={int(np.abs(a.astype(int) - b).max())}"
    elif media == "pdf" and shutil.which("pdftoppm"):
        import numpy as np
        from PIL import Image

        with tempfile.TemporaryDirectory() as td:
            for name, data in (("o", od), ("c", cd)):
                Path(td, f"{name}.pdf").write_bytes(data)
                subprocess.run(["pdftoppm", "-r", "150", "-gray", "-f", "1", "-l", "1", f"{td}/{name}.pdf", f"{td}/{name}"], check=True)
            pa = sorted(Path(td).glob("o-*.pgm"))[0]
            pb = sorted(Path(td).glob("c-*.pgm"))[0]
            a, b = np.array(Image.open(pa)).astype(int), np.array(Image.open(pb)).astype(int)
            line += f"  page-1 render @150dpi: mean |delta|={np.abs(a - b).mean():.4f} grey levels"
    print(line)
