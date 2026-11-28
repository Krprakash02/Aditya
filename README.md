# PQ-Trace

**Cryptographic attribution and immutable decryption provenance for multi-recipient encrypted documents. Post-quantum throughout, runs fully air-gapped.**

A sender encrypts a document **once** for a group. Each recipient decrypts it independently, and every decryption:

1. is **gated by the ledger**. The content key cannot be reconstructed until a quorum of validators releases its escrow half, and validators only do that for a decryption record that is already committed.
2. is **signed by the recipient** with their own **ML-DSA-87** key (FIPS 204), so the record is non-repudiable.
3. is **committed to a permissioned BFT blockchain** run by independent custodians. A record can't be altered or erased without forging a quorum of post-quantum validator signatures.
4. produces a copy that is **visually identical but forensically unique**. An invisible watermark specific to that recipient and session is embedded at the moment of decryption.

Given a leaked copy, even an excerpt, a screenshot or a re-saved file, `pqtrace trace` extracts the watermark, matches it against the signed ledger record, and emits a **self-contained evidence bundle**. Anyone can verify that bundle offline using only the organisation's pinned root-CA fingerprint.

```
$ pqtrace trace --dir org --as investigator --leaked leaks/pastebin-excerpt.txt --out evidence.json
ATTRIBUTED: leaked copy was decrypted by 'bob'
  document  : 61d18971dc37545738511c0b9db8203b (Kestrel kestrel-memo) sent by hq-sender
  session   : 72b3663cb47d3cce96f124f63b67089e  requested 2026-11-28T13:12:02.925Z
  ledger    : block 13 at 2026-11-28T13:12:03.011Z
  watermark : 8f8b00a838a662f6 via text

$ pqtrace verify --evidence evidence.json --root-fp 49e0abe0... --leaked leaks/pastebin-excerpt.txt --watermark-key org/secrets/watermark.key
  PASS  genesis signed by pinned root CA
  PASS  decryption record committed (Merkle proof + 3-of-4 ML-DSA commit QC)
  PASS  record signed with the recipient's own post-quantum key (non-repudiation)  [ML-DSA-87 signature by bob]
  PASS  document registered by an authorised sender and recipient on its distribution list
  PASS  extracted watermark opens the signed commitment  [SHA3(session || 8f8b00a838a662f6) == wm_commit]
  PASS  watermark re-extracted from supplied file  [independent re-extraction agrees]
  PASS  evidence bundle signed by an authorised investigator (chain of custody)
  ...
VALID: attribution to 'bob' for document 61d18971dc37545738511c0b9db8203b
```

## Quick start (single machine, no network)

```bash
pip install -e '.[office,dev]'      # or offline: see "Air-gapped installation"
bash scripts/demo.sh                # full scenario: 4 validator processes, 5 recipients, 4 leaks, 2 rogue admins
python3 -m pytest -q                # 52 tests
```

The demo walks through every step of the required workflow and two insider attacks on the audit trail. Its output is in `demo-run/`.

| Demo step | What it shows |
|---|---|
| 3 | `.txt`, `.docx`, `.png` and `.pdf` encrypted **once** for 5 recipients |
| 4 | Each decryption commits a signed ML-DSA record **before** escrow shares are released |
| 5 | Copies are visually identical (rendered text equal, image PSNR ≈ 41.7 dB, PDF render Δ ≈ 0.15 grey levels) but every SHA3 hash differs |
| 6–7 | Four laundered leaks are attributed correctly: stripped text excerpt, DOCX pasted as text, 80 % JPEG screenshot, single PDF page |
| 8 | Offline verification of the evidence bundle |
| 9–10 | A root administrator rewrites validator-2's database to frame another user. The audit flags it and attribution is unaffected |
| 11–12 | A second admin erases blocks on validator-3. Both nodes quarantine the bad data and heal from the quorum |
| 13 | Forged evidence (recipient edited) fails 3 independent checks |

### CLI

```bash
pqtrace init    --dir org                         # offline CA, validators, identities, genesis, watermark key
pqtrace up      --dir org                         # start the 4 validators (or `pqtrace node --id validator-N` per machine)
pqtrace encrypt --dir org --as hq-sender --to alice,bob,carol --in report.pdf --out report.pdf.pqt
pqtrace decrypt --dir org --as alice --in report.pdf.pqt --out report.pdf
pqtrace trace   --dir org --as investigator --leaked leaked.pdf --out evidence.json
pqtrace verify  --evidence evidence.json --root-fp <pinned-root-fingerprint> [--leaked leaked.pdf]
pqtrace audit   --dir org                         # tamper audit of every validator + cross-validator comparison
pqtrace repair  --dir org --id validator-2        # quarantine invalid local data, resync from the quorum
pqtrace issue   --dir org --subject frank --roles recipient
pqtrace revoke  --dir org --subject erin --reason "left organisation"
pqtrace ledger  --dir org                         # download, re-verify and list the chain
pqtrace selftest                                  # PQC power-on self tests
```

Keystore passphrases come from `--passphrase`, the `PQTRACE_PASSPHRASE` environment variable, or an interactive prompt.

## How it works

```mermaid
sequenceDiagram
    participant S as Sender
    participant L as PQ-BFT ledger (4 validators)
    participant R as Recipient client
    participant I as Investigator
    S->>S: CEK = HKDF(R ‖ E). AES-256-GCM encrypt once
    S->>S: wrap R per recipient (ML-KEM-1024). Shamir-split E 3-of-4, one ML-KEM share per validator
    S->>L: DOC_REGISTER (ML-DSA-87 signed; recipients, envelope hash, escrow shares)
    R->>R: new session: session_id, 64-bit watermark id, ephemeral ML-KEM key
    R->>L: DECRYPT_RECORD signed with recipient's ML-DSA key (commits SHA3(session ‖ wm_id))
    L-->>R: commit proof (Merkle path + 3-of-4 ML-DSA quorum certificate), verified locally
    R->>L: escrow release request (validators check the committed record)
    L-->>R: ≥3 shares, each ML-KEM-encrypted to the session key + validator-signed
    R->>R: rebuild E, decapsulate R, decrypt, embed watermark
    R->>L: DECRYPT_RECEIPT (hash of the fingerprinted copy)
    I->>L: download + re-verify whole chain
    I->>I: extract watermark → match commitment → signed evidence bundle
```

| Layer | Mechanism | Standard |
|---|---|---|
| Key establishment | ML-KEM-1024 (per recipient, per validator share, per session) | FIPS 203 |
| Digital signatures | ML-DSA-87 for the root CA, users, validators, consensus votes and evidence, with per-message-type context strings | FIPS 204 |
| Bulk encryption | AES-256-GCM | SP 800-38D |
| KDF / hashing | HKDF-SHA3-256, SHA3-256, SHAKE-256 | SP 800-56C, FIPS 202 |
| Keystore | PBKDF2-HMAC-SHA-256 (600 k iterations) + AES-256-GCM | SP 800-132 |
| Escrow | Shamir secret sharing over GF(2⁸), k = 2f+1 | |
| Ledger | Permissioned two-phase locking BFT (HotStuff/Tendermint family), n = 3f+1, quorum certificates of ML-DSA votes, SHA3 Merkle trees | |

The CNSA 2.0 Category-5 sets are the default. ML-KEM-768 / ML-DSA-65 are also supported. All cryptography runs in the OpenSSL 4 library bundled inside the `cryptography` wheel. There are **no external services, no cloud KMS and no public blockchain**.

More detail is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (protocol and data formats) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) (attacker capabilities and limitations).

### Forensic watermark engines

| Media | Technique | Survives (tested) | Does not survive |
|---|---|---|---|
| Text (`.txt`, `.md`) | 3 layers: zero-width payload frames; keyed Cyrillic homoglyphs in two self-synchronising families (word context, sentence context); line-end parity. Chase soft-decision decoding | Copy-paste, zero-width stripping, confusables (homoglyph → Latin) normalisation, trailing-space stripping, excerpts (≈ 600 chars with zero-width chars intact; ≈ 1.5–2.5 KB of non-repetitive text without them), re-marking | Retyping / OCR; stripping zero-width chars *and* normalising homoglyphs together; very short sanitised excerpts |
| Word (`.docx`) | Same text layers applied inside runs, so formatting is untouched | Everything above, plus copying the body into plain text | Same as text |
| PDF | Keyed ±0.37/1000-em micro-kerning in `TJ` operators, drift-compensated per run, CID-font aware | Re-saving, page extraction / reordering, metadata stripping | Re-distilling ("print to PDF"), print-and-scan, text extraction |
| Images (PNG/JPEG/BMP/TIFF/WebP) | Blind DCT-domain QIM on 5 mid-frequency luminance coefficients, keyed 16×16-cell tiling. Extraction searches 64 grid offsets × 256 tile phases, plus rescale hypotheses taken from ledger receipts | JPEG Q50, arbitrary crops, crop+JPEG, Gaussian noise, brightness shift, 50–80 % rescale (screenshots) of natural images. PSNR ≈ 41.5 dB | Rotation; heavy rescaling of thin-line scans (> 5 %); amplitude-scaling ("gain") attacks on highly textured images |

Every copy carries a fresh random 64-bit id plus a CRC-32. The ledger stores only `SHA3-256(tag ‖ session_id ‖ wm_id)`. A ledger reader therefore can't learn anyone's watermark to frame them, and a decoded id is confirmed by the signed commitment, so a wrong id would have to collide a 2⁻⁶⁴ event.

## Requirements traceability

| Requirement | Where |
|---|---|
| Unique invisible watermark generated at decryption time | `workflow/recipient.py` (fresh `wm_id` per session), `watermark/` |
| Specific to recipient and session | Random per-session id, committed in the recipient-signed `DECRYPT_RECORD` |
| Visually identical, forensically distinct | Demo step 5, `tests/test_watermark.py`, `tests/test_end_to_end.py` |
| Decryption bound to recipient identity by their own private key | `DECRYPT_RECORD` signed with the recipient's ML-DSA key (`ledger/tx.py`). The PKI binds the key to the identity (`identity/pki.py`) |
| NIST PQC for key exchange and signatures | ML-KEM (FIPS 203) and ML-DSA (FIPS 204) only. No RSA, ECDH or ECDSA anywhere (`crypto/pqc.py`) |
| Immutable audit layer on blockchain/DLT | `ledger/`: hash-chained blocks, Merkle proofs, BFT commit QCs |
| No single admin or compromised account can modify or delete | n = 4 custodians, f = 1. Edits break QCs; audit, quarantine and resync (demo steps 9–12, `tests/test_ledger.py`) |
| Extract watermark from a leaked copy | `watermark/__init__.py::extract` (blind, geometry search) |
| Look it up against the ledger | `forensics/trace.py` (locally re-verified chain, commitment match) |
| Cryptographically verifiable record of the recipient | Evidence bundle + `pqtrace verify` (offline, needs only the pinned root fingerprint) |
| Fully offline / air-gapped | No outbound calls. Validators talk over the LAN. Offline install bundle via `scripts/build_wheelhouse.sh` |
| No cloud KMS | Local passphrase keystores (`crypto/keystore.py`), the HSM / smart-card seam |
| No public blockchain | Self-hosted permissioned validators |

## Air-gapped installation

```bash
# on a connected staging machine
bash scripts/build_wheelhouse.sh                 # wheels + SHA3-256 manifest
# carry wheelhouse/ across the gap, then on each host
pip install --no-index --find-links wheelhouse/ 'pqtrace[office]'
```

Typical deployment: four validator hosts, each run by a different custodian (e.g. Security, Legal, IT, Internal Audit), on an isolated LAN. Clients and the investigator workstation reach the validators over HTTP. Message integrity and confidentiality are enforced at the application layer with ML-DSA and ML-KEM, so the transport needs no (classical) TLS. The root CA key stays offline after provisioning.

## Repository layout

```
pqtrace/crypto/      ML-KEM / ML-DSA wrappers + self-test, AES-GCM, HKDF, Shamir, keystore
pqtrace/identity/    offline PKI (ML-DSA-87 root CA, JSON certificates)
pqtrace/watermark/   payload/ECC, text, docx, pdf and image engines
pqtrace/ledger/      chain primitives, tx rules, state machine, BFT node, store, transports, client
pqtrace/workflow/    provisioning, envelope/sender, recipient, cluster runner
pqtrace/forensics/   trace and offline evidence verification
scripts/             demo, sample generator, leak simulator, rogue-admin simulator, wheelhouse builder
tests/               52 tests: crypto, watermark robustness, ledger faults/tamper, end-to-end
```
