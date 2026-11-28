# Threat model

## Attacks addressed

| Attacker / attack | Mitigation | Demonstrated |
|---|---|---|
| Recipient leaks their copy | Per-session watermark → signed record → evidence bundle | Demo 6–8, `test_leak_is_attributed_and_evidence_verifies` |
| Recipient denies having decrypted | The record is signed with *their* ML-DSA key, which their certificate binds to their identity. The escrow is released only after the record commits | `verify` check "record signed with the recipient's own post-quantum key" |
| Recipient decrypts "off the books" with a modified client | Impossible without the escrow half E, which validators release only for a committed, recipient-signed record | `test_escrow_requires_committed_signed_record` |
| Leaker launders the copy: strips zero-width chars, normalises homoglyphs, trims whitespace, excerpts, pastes DOCX as text, screenshots, re-encodes JPEG, crops, extracts PDF pages | Redundant, independently decodable layers; self-synchronising keys; geometric search; soft decoding | `test_watermark.py`, demo step 6 |
| Framing: another insider plants a victim's watermark | The ledger stores only `SHA3(session ‖ wm_id)`. The victim's id exists only inside the victim's copy | Design (64-bit preimage per record) |
| Privileged admin edits or erases records on their validator | Edits break Merkle roots, hash links and commit QCs (which need 2f+1 other custodians' keys). Audit detects it; quarantine and resync heal it; investigators re-verify the chain themselves | Demo 9–12, `test_tamper_detected_quarantined_and_healed` |
| Up to f validators Byzantine | BFT safety: two conflicting commit-QCs would require an honest validator to break its lock or double-vote | `test_vote_once_per_round_and_lock_rule`, `test_qc_forgery_detected` |
| Validator crash | Round timeout + leader rotation; restarted node syncs | `test_liveness_with_crashed_leader` |
| f+1 or more validators down | No commit, hence no decryption (fails closed); resumes when the quorum returns | `test_no_commit_without_quorum` |
| Forged or edited evidence | Every claim is checked against signatures under the pinned root | Demo 13, `test_forged_evidence_rejected` |
| Revoked or departed employee | Revocation on the ledger; validators refuse records and escrow release | `test_revoked_recipient_cannot_decrypt` |
| Harvest-now-decrypt-later quantum adversary | ML-KEM-1024 + AES-256 for every confidentiality path; ML-DSA-87 for every signature | — |
| Network attacker on the LAN | Application-layer signatures on all consensus and escrow messages; escrow shares are ML-KEM-encrypted end to end | Design |
| Tampered envelope | Sender ML-DSA signature, AEAD with header binding | `test_tampered_envelope_rejected` |

## Assumptions and limitations (stated honestly)

* **Trusted client.** The recipient application embeds the watermark after decryption. A recipient who reverse-engineers the client can obtain the plaintext *after* a record has been committed. Attribution of the decryption event is preserved, but that copy may then carry no watermark. Mitigations: managed endpoints, code signing, attested execution (TEE) or server-side rendering. The ledger still names every person who decrypted the document.
* **Watermark key distribution.** Clients and investigators share an organisation watermark key. An insider who extracts it can attempt targeted removal, but still can't frame anyone (see the commitment design above).
* **Collusion.** Several recipients comparing or averaging their copies can locate and strip marks. Collusion-resistant fingerprinting codes (e.g. Tardos) are a natural extension of the payload layer.
* **Text capacity.** The homoglyph layers key off content. Passages repeated verbatim carry the same bits, and a short excerpt (< ~1.5 KB) with zero-width characters stripped may not decode. Retyping or OCR defeats every text-level mark.
* **Images.** The DCT/QIM mark is not rotation-invariant. It is sensitive to amplitude scaling ("gain") on highly textured images, and scanned thin-line documents tolerate only ~5 % rescaling. Rational dither modulation and a synchronisation template are the planned upgrades.
* **PDF.** Micro-kerning survives re-saving and page extraction, not re-distilling, print-and-scan or text extraction. Rasterising pages and applying the image engine is the fallback for high-risk PDFs.
* **Liveness under Byzantine leaders** relies on round timeouts. Safety does not depend on timing.
* **Keystore.** PBKDF2 + AES-GCM files protected by a passphrase. In production, put the keystore on a PKCS#11 HSM or smart card. `crypto/keystore.py` is the single seam for that.
* **Clocks.** Validators enforce a configurable skew window (default 15 min) between client and block timestamps. An offline NTP source on the LAN is recommended.
