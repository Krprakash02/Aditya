import itertools
import os

import pytest

from pqtrace.crypto import shamir
from pqtrace.crypto.keystore import Identity
from pqtrace.crypto.pqc import KemPrivateKey, SigningKey, self_test
from pqtrace.crypto.sym import aead_decrypt, aead_encrypt
from pqtrace.identity.pki import issue_cert, verify_cert, verify_root
from pqtrace.util import PQTraceError, canonical


def test_self_test_all_parameter_sets():
    res = self_test()
    assert all(v == "ok" for v in res.values())
    assert {"ML-DSA-87", "ML-KEM-1024"} <= set(res)


@pytest.mark.parametrize("alg", ["ML-DSA-65", "ML-DSA-87"])
def test_mldsa_context_separation(alg):
    k = SigningKey.generate(alg)
    sig = k.sign(b"record", "pqtrace/tx/DECRYPT_RECORD")
    assert k.public.verify(sig, b"record", "pqtrace/tx/DECRYPT_RECORD")
    assert not k.public.verify(sig, b"record", "pqtrace/tx/DOC_REGISTER")  # no cross-type replay
    assert not k.public.verify(sig, b"recorD", "pqtrace/tx/DECRYPT_RECORD")
    assert not SigningKey.generate(alg).public.verify(sig, b"record", "pqtrace/tx/DECRYPT_RECORD")


@pytest.mark.parametrize("alg", ["ML-KEM-768", "ML-KEM-1024"])
def test_mlkem_roundtrip_and_seed_reload(alg):
    k = KemPrivateKey.generate(alg)
    ss, ct = k.public.encapsulate()
    assert KemPrivateKey(alg, k.seed()).decapsulate(ct) == ss
    assert KemPrivateKey.generate(alg).decapsulate(ct) != ss  # implicit rejection


def test_shamir_threshold():
    s = os.urandom(32)
    shares = shamir.split(s, 4, 3)
    for combo in itertools.combinations(shares, 3):
        assert shamir.combine(list(combo), 3) == s
    with pytest.raises(PQTraceError):
        shamir.combine(shares[:2], 3)
    assert shamir.combine(shares[:2], 2) != s  # wrong threshold yields garbage, not the secret


def test_aead_detects_tampering():
    key = os.urandom(32)
    n, ct = aead_encrypt(key, b"secret", b"aad")
    assert aead_decrypt(key, n, ct, b"aad") == b"secret"
    with pytest.raises(PQTraceError):
        aead_decrypt(key, n, ct[:-1] + bytes([ct[-1] ^ 1]), b"aad")
    with pytest.raises(PQTraceError):
        aead_decrypt(key, n, ct, b"other")


def test_keystore_roundtrip_and_wrong_passphrase(tmp_path):
    ident = Identity.generate("alice")
    ident.save(tmp_path / "k.json", "pw")
    back = Identity.load(tmp_path / "k.json", "pw")
    assert back.sig.public == ident.sig.public and back.kem.public == ident.kem.public
    with pytest.raises(PQTraceError):
        Identity.load(tmp_path / "k.json", "nope")
    assert b"sig_seed" not in (tmp_path / "k.json").read_bytes()


def test_pki_chain_roles_and_foreign_ca():
    ca = Identity.generate("root-ca", kem_alg=None)
    root = issue_cert(ca, None, ca, ["ca"])
    verify_root(root)
    alice = Identity.generate("alice")
    cert = issue_cert(ca, root, alice, ["recipient"])
    verify_cert(cert, root, role="recipient")
    with pytest.raises(PQTraceError):
        verify_cert(cert, root, role="sender")
    rogue = Identity.generate("root-ca", kem_alg=None)
    rogue_root = issue_cert(rogue, None, rogue, ["ca"])
    with pytest.raises(PQTraceError):
        verify_cert(issue_cert(rogue, rogue_root, alice, ["recipient"]), root)
    forged = dict(cert, roles=["recipient", "sender"])
    with pytest.raises(PQTraceError):
        verify_cert(forged, root)


def test_canonical_rejects_floats():
    with pytest.raises(PQTraceError):
        canonical({"a": 1.5})
    assert canonical({"b": 1, "a": [2, "x"]}) == b'{"a":[2,"x"],"b":1}'
