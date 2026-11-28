import io
import json

import numpy as np
import pytest
from PIL import Image

from pqtrace.crypto.keystore import Identity
from pqtrace.forensics.trace import trace_leak, verify_evidence
from pqtrace.identity.pki import cert_fp
from pqtrace.ledger.tx import make_tx
from pqtrace.util import PQTraceError, now_iso
from pqtrace.watermark.image import psnr
from pqtrace.watermark.text import strip_invisible, to_skeleton
from pqtrace.workflow.envelope import encrypt_document, unpack
from pqtrace.workflow.recipient import decrypt_document

RCPTS = ["alice", "bob", "carol", "dave", "erin"]


@pytest.fixture(scope="module")
def memo(org_env, memo_text):
    org, pw = org_env["org"], org_env["pw"]
    env, info = encrypt_document(org, org.identity("hq-sender", pw), memo_text.encode(), RCPTS, "memo.txt", "Kestrel")
    copies = {who: decrypt_document(org, org.identity(who, pw), env) for who in ("alice", "bob", "carol")}
    return {"env": env, "info": info, "copies": copies}


def test_broadcast_once_decrypt_individually(memo, memo_text):
    header, _ = unpack(memo["env"])
    assert sorted(header["recipients"]) == RCPTS
    texts = {w: c[0].decode() for w, c in memo["copies"].items()}
    norm = lambda s: "\n".join(l.rstrip() for l in to_skeleton(strip_invisible(s)).split("\n"))  # noqa: E731
    assert len({norm(t) for t in texts.values()}) == 1 and norm(texts["alice"]) == norm(memo_text)
    assert len(set(texts.values())) == 3  # forensically distinct
    assert len({c[1]["session_id"] for c in memo["copies"].values()}) == 3


def test_leak_is_attributed_and_evidence_verifies(org_env, memo):
    org = org_env["org"]
    inv = org.identity("investigator", org_env["pw"])
    leak = strip_invisible(memo["copies"]["bob"][0].decode())[400:2800].encode()
    ev = trace_leak(org, inv, leak, "leak.txt")
    assert ev["verdict"] == "ATTRIBUTED" and ev["attribution"]["recipient"] == "bob"
    ev = json.loads(json.dumps(ev))  # survives serialisation
    rep = verify_evidence(ev, org_env["cfg"]["root_fp"], leak, org.watermark_key())
    assert rep["valid"], rep
    # wrong pinned root -> invalid
    assert not verify_evidence(ev, "0" * 64)["valid"]


def test_forged_evidence_rejected(org_env, memo):
    org = org_env["org"]
    ev = trace_leak(org, None, memo["copies"]["alice"][0], "a.txt")
    assert ev["exact_copy_match"] and ev["attribution"]["recipient"] == "alice"
    for mutate in (
        lambda e: e["ledger"]["decryption_record"]["tx"].update(signer="carol"),
        lambda e: e["ledger"]["decryption_record"]["tx"]["body"].update(wm_commit="0" * 64),
        lambda e: e["ledger"]["decryption_record"]["proof"]["header"].update(timestamp=now_iso()),
        lambda e: e["watermark"].update(wm_id="00" * 8),
    ):
        forged = json.loads(json.dumps(ev))
        mutate(forged)
        assert not verify_evidence(forged, org_env["cfg"]["root_fp"])["valid"]


def test_unmarked_or_foreign_document_not_attributed(org_env, memo_text):
    ev = trace_leak(org_env["org"], None, memo_text.encode(), "orig.txt")
    assert ev["verdict"] == "UNATTRIBUTED"


def test_non_recipient_cannot_decrypt(org_env, memo):
    org = org_env["org"]
    with pytest.raises(PQTraceError):
        decrypt_document(org, org.identity("investigator", org_env["pw"]), memo["env"])


def test_escrow_requires_committed_signed_record(org_env, memo):
    """Validators refuse to release shares for anything but a committed record."""
    org = org_env["org"]
    res = list(org.peers.values())[0].call("escrow_release", {"record_tx": "ab" * 32, "ephemeral_alg": "ML-KEM-1024",
                                                              "ephemeral_pk": "AA=="})
    assert "error" in res
    # a real record but a different ephemeral key (session hijack) is refused
    rec_tx = memo["copies"]["alice"][1]["record_tx"]
    from pqtrace.crypto.pqc import KemPrivateKey

    k = KemPrivateKey.generate("ML-KEM-1024")
    res = list(org.peers.values())[0].call("escrow_release", {"record_tx": rec_tx, "ephemeral_alg": "ML-KEM-1024",
                                                              "ephemeral_pk": k.public.to_b64()})
    assert "error" in res and "ephemeral" in res["error"]


def test_tampered_envelope_rejected(org_env, memo):
    org = org_env["org"]
    env = bytearray(memo["env"])
    env[-5] ^= 1
    with pytest.raises(PQTraceError):
        decrypt_document(org, org.identity("dave", org_env["pw"]), bytes(env))


def test_revoked_recipient_cannot_decrypt(org_env, memo):
    org = org_env["org"]
    ca = Identity.load(org.dir / "ca" / "root.key", org_env["pw"])
    body = {"fp": cert_fp(org.cert("erin")), "subject": "erin", "reason": "left organisation", "revoked_at": now_iso()}
    org.client.submit_and_wait(make_tx(ca, cert_fp(org.root), "CERT_REVOKE", body, org.cfg["chain_id"]))
    with pytest.raises(PQTraceError, match="revoked|no valid certificate"):
        decrypt_document(org, org.identity("erin", org_env["pw"]), memo["env"])


def test_image_document_end_to_end(org_env):
    org, pw = org_env["org"], org_env["pw"]
    from PIL import ImageFilter

    rng = np.random.default_rng(5)
    y, x = np.mgrid[0:320, 0:448]
    base = np.stack([128 + 60 * np.sin(x / 31.0), 110 + 50 * np.cos((x + y) / 47.0), 140 + 40 * np.sin(y / 23.0)], -1)
    img = Image.fromarray(np.clip(base + rng.normal(0, 12, base.shape), 0, 255).astype(np.uint8)).filter(
        ImageFilter.GaussianBlur(1.2))
    b = io.BytesIO()
    img.save(b, format="PNG")
    env, _ = encrypt_document(org, org.identity("hq-sender", pw), b.getvalue(), ["alice", "bob"], "photo.png")
    a, _ = decrypt_document(org, org.identity("alice", pw), env)
    bb, _ = decrypt_document(org, org.identity("bob", pw), env)
    ia, ib = (np.array(Image.open(io.BytesIO(x)).convert("RGB")) for x in (a, bb))
    assert psnr(ia, np.array(img)) > 38 and not np.array_equal(ia, ib)
    shot = io.BytesIO()
    Image.open(io.BytesIO(bb)).resize((336, 240)).save(shot, format="JPEG", quality=75)
    ev = trace_leak(org, None, shot.getvalue(), "shot.jpg")
    assert ev["verdict"] == "ATTRIBUTED" and ev["attribution"]["recipient"] == "bob"
