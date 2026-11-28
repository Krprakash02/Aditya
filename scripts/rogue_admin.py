"""Simulate a privileged administrator tampering with ONE validator's database.

    python scripts/rogue_admin.py <org-dir> <validator-id> reassign <from> <to>
        rewrite every decryption record by <from> so it names <to> (framing),
        even recomputing the Merkle root and block hash to cover the edit
    python scripts/rogue_admin.py <org-dir> <validator-id> erase
        delete the newest blocks (destroying the evidence)

The admin has full root access to that machine, but not to the other
validators' signing keys, so the commit QCs cannot be re-forged.
"""

import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pqtrace.ledger.chain import block_hash, merkle_root, tx_hash  # noqa: E402
from pqtrace.util import canonical  # noqa: E402

org, vid, action = sys.argv[1], sys.argv[2], sys.argv[3]
db = sqlite3.connect(Path(org) / "nodes" / vid / "ledger.db")
rows = db.execute("SELECT height, block FROM blocks ORDER BY height").fetchall()
if action == "erase":
    keep = max(1, len(rows) - 3)
    db.execute("DELETE FROM blocks WHERE height > ?", (keep,))
    db.commit()
    print(f"[rogue admin] deleted blocks {keep + 1}..{len(rows)} on {vid}")
    sys.exit(0)
src, dst = sys.argv[4], sys.argv[5]
n = 0
for h, raw in rows:
    block = json.loads(raw)
    changed = False
    for tx in block["txs"]:
        if tx["type"] in ("DECRYPT_RECORD", "DECRYPT_RECEIPT") and tx["signer"] == src:
            tx["signer"] = dst
            if "recipient" in tx["body"]:
                tx["body"]["recipient"] = dst
            changed = True
            n += 1
    if changed:
        block["header"]["merkle_root"] = merkle_root([tx_hash(t) for t in block["txs"]])
        db.execute("UPDATE blocks SET block = ?, hash = ? WHERE height = ?",
                   (canonical(block).decode(), block_hash(block["header"]), h))
db.commit()
print(f"[rogue admin] rewrote {n} transactions on {vid}: {src} -> {dst} (Merkle root + block hash recomputed)")
