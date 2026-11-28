"""Generate sample sensitive documents (TXT, DOCX, PNG, PDF) for the demo."""

import io
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

out = Path(sys.argv[1] if len(sys.argv) > 1 else "samples")
out.mkdir(parents=True, exist_ok=True)

paras = [
    "This memorandum sets out the revised deployment schedule for Project Kestrel. It is distributed to the "
    "programme board only and must not be forwarded, printed or discussed outside the distribution list.",
    "Phase one begins on the third of next month with the relocation of the northern depot. Transport windows "
    "have been negotiated with two carriers; their identities and rates are commercially sensitive.",
    "Phase two consolidates the eastern and western inventories. Any slippage beyond ten working days must be "
    "escalated to the programme director with a written impact assessment and a recovery plan.",
    "The vendor shortlist remains confidential until contracts are signed. Board members who are approached by "
    "any shortlisted vendor must declare the contact to the integrity office within two working days.",
    "Budget figures in annex B supersede all earlier drafts. The contingency reserve is held centrally and can "
    "only be released by joint approval of the finance lead and the programme director.",
    "Questions about this memorandum should be raised in the closed session of the next board meeting and never "
    "by email, chat or telephone, because those channels are not cleared for this classification.",
]
paras += [
    "Annex A lists the depot coordinates, which are withheld from this copy. Requests for the annex must be made "
    "in person to the security office and are logged against the requester's badge number.",
    "The relocation team will be briefed in three groups. Group leaders receive the detailed route cards on the "
    "morning of departure and must return them to the duty officer by the end of the same day.",
    "Communications during the move use the dedicated radio net only. Personal phones remain switched off inside "
    "the depot perimeter, and any exception has to be approved by the site commander.",
    "Lessons learned from the pilot relocation are summarised in annex C. The two incidents recorded there were "
    "caused by late paperwork, not by equipment failure, and the checklist has been amended accordingly.",
]
text = "PROJECT KESTREL - RESTRICTED\nDistribution: programme board\n\n" + "\n\n".join(paras) + "\n"
(out / "kestrel-memo.txt").write_text(text, encoding="utf-8")

try:
    from docx import Document

    d = Document()
    d.add_heading("Project Kestrel - Board Briefing", 0)
    for p in paras:
        para = d.add_paragraph(p.split(". ")[0] + ". ")
        r = para.add_run(". ".join(p.split(". ")[1:]))
        r.italic = True
    t = d.add_table(rows=3, cols=2)
    for i, (k, v) in enumerate([("Depot", "Northern sector"), ("Window", "Third of next month"), ("Owner", "Programme director")]):
        t.cell(i, 0).text, t.cell(i, 1).text = k, v
    d.save(out / "kestrel-briefing.docx")
except ImportError:
    pass

rng = np.random.default_rng(7)
h, w = 540, 720
y, x = np.mgrid[0:h, 0:w]
base = np.stack([110 + 70 * np.sin(x / 41.0) + 25 * np.cos(y / 17.0), 95 + 60 * np.cos((x + y) / 63.0),
                 120 + 50 * np.sin(y / 29.0)], -1) + rng.normal(0, 14, (h, w, 3))
img = Image.fromarray(np.clip(base, 0, 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(1.1))
dr = ImageDraw.Draw(img)
for _ in range(25):
    x0, x1 = sorted(rng.integers(0, w, 2))
    y0, y1 = sorted(rng.integers(0, h, 2))
    dr.rectangle([int(x0), int(y0), int(x1), int(y1)], outline=tuple(int(v) for v in rng.integers(0, 255, 3)), width=3)
dr.text((20, 20), "KESTREL SITE SURVEY - RESTRICTED", fill=(255, 255, 255))
img.save(out / "kestrel-survey.png")

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    c = canvas.Canvas(str(out / "kestrel-annex.pdf"), pagesize=A4)
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, 800, "Annex B - Budget (RESTRICTED)")
    c.setFont("Helvetica", 10)
    yy = 775
    for p in paras:
        words, line = p.split(), ""
        for wd in words:
            if len(line) + len(wd) > 95:
                c.drawString(50, yy, line)
                yy -= 14
                line = ""
            line += wd + " "
        c.drawString(50, yy, line)
        yy -= 24
    c.save()
except ImportError:
    pass
print("samples written to", out)
