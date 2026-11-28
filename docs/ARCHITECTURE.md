# Architecture

## Actors and trust

| Actor | Holds | Trusted for |
|---|---|---|
| Root CA (offline) | ML-DSA-87 root key | Issuing identity certificates; signing genesis; revocations |
| Validators (n = 3f+1, default 4) | ML-DSA-87 consensus key, ML-KEM-1024 escrow key, ledger replica | At most f faulty (Byzantine for safety, crash for liveness) |
| Sender | ML-DSA / ML-KEM identity, `sender` role | Choosing the distribution list |
| Recipient client | ML-DSA / ML-KEM identity, watermark key | Embedding the watermark (managed endpoint) |
| Investigator | ML-DSA identity, watermark key | Running the extraction. Its output is independently verifiable |
| Verifier (court, auditor) | Root-CA fingerprint only | Nothing: re-checks everything |

## Envelope (`.pqt`)

```
"PQTRACE\x01" | u32 header length | canonical-JSON header | AES-256-GCM ciphertext
```

Header fields: `doc_id`, `chain_id`, `genesis_hash`, `filename`, `media_type`, `label`, `created`, `sender`, `sender_cert` (+ fp), `recipients{subject: {cert_fp, kem_alg, kem_ct, nonce, wrapped_r}}`, `escrow{threshold, validators}`, `aead{alg, nonce}`, `ciphertext_sha3`, and `signature` (the sender's ML-DSA signature over everything else).

Key schedule:

```
R, E  <- random 32 bytes each
CEK   = HKDF-SHA3-256(ikm = R || E, salt = doc_id, info = "pqtrace/cek/v1")
per recipient i:  (ss_i, ct_i) = ML-KEM.Encaps(pk_i)
                  wrapped_R_i  = AES-GCM(HKDF(ss_i, doc_id, "pqtrace/kek/v1|" i), R, aad = doc_id|i)
per validator j:  share_j = Shamir(E, n, k)_j
                  enc_j = AES-GCM(HKDF(ML-KEM.Encaps(pk_vj).ss, doc_id, "pqtrace/escrow-share/v1|" j), share_j)
content = AES-GCM(CEK, nonce, plaintext, aad = SHA3(tag || header without signature/ciphertext hash))
```

Validators never see R, so even all validators colluding cannot decrypt. A recipient holding R still needs k validators to release E.

## Transactions

All are `{v, type, body, signer, signer_cert_fp, sig}` with
`sig = ML-DSA.Sign(sk, canonical({v, type, body, signer, signer_cert_fp, chain_id}), ctx = "pqtrace/tx/<type>")`.

| Type | Signed by | Key validity rules (re-executed by every validator) |
|---|---|---|
| `CERT_REGISTER` | The certified key itself (proof of possession) | Issued by the root CA, valid now, not a validator/CA cert |
| `CERT_REVOKE` | Root CA | Known, not already revoked |
| `DOC_REGISTER` | Sender | `sender` role, unique `doc_id`, all recipients registered, exactly one escrow share per validator, threshold = chain parameter |
| `DECRYPT_RECORD` | Recipient | `recipient` role, cert valid and not revoked, document registered, signer on its recipient list, matching envelope hash, unique session id and watermark commitment, timestamp within skew of block time |
| `DECRYPT_RECEIPT` | Recipient | References a committed record of the same signer and session, one per record |

`DECRYPT_RECORD.body`: `doc_id, header_sha3, recipient, session_id, wm_commit = SHA3(tag || session_id || wm_id), wm_scheme, media_type, ephemeral_kem_alg, ephemeral_kem_pk_sha3, requested_at, client`.

## Ledger

* **Block** = `{header, txs}`. Header fields: `chain_id, height, round, prev_hash, merkle_root, tx_count, timestamp, proposer, validator_set`. `block_hash = SHA3(tag || canonical(header))`. The Merkle tree is SHA3 with leaf/node domain separation; odd nodes are promoted, not duplicated.
* **Genesis** holds the root CA cert, validator certs, initial user certs and parameters (`f`, `quorum = n − f`, `escrow_threshold`, block size, clock skew). It is signed by the root CA, and its hash is pinned in `org.json`.
* **Consensus**, per height `h`, round `r`, leader `validators[(h + r) mod n]`:
  1. *new-round*: the leader collects ≥ quorum statuses with each validator's locked prepare-QC.
  2. *propose*: it re-proposes the highest locked block (with the QC as justification) or builds a new block.
  3. *prepare*: each validator verifies the proposer and its signature, re-executes all transactions and votes at most once per (h, r). A validator locked on B votes for B′ ≠ B only if the justification QC is from a later round than its lock.
  4. *precommit*: 2f+1 prepare votes form the prepare-QC. Validators lock on it and send commit votes.
  5. *decide*: 2f+1 commit votes form the commit-QC, and the block is appended.

  Rounds time out exponentially (1.5 s × 1.5^r) and rotate the leader. Messages are signed (`pqtrace/vote/v1`, `pqtrace/proposal/v1`). Vote and lock state is persisted before replying.
* **Sync**: lagging nodes pull blocks from peers and accept each only after verifying its commit-QC and re-executing it.
* **Audit**: re-verifies the on-disk chain from genesis (hash links, Merkle roots, QC signatures, every transaction rule) and compares it to the served chain. The CLI also cross-compares block hashes across validators.
* **Self-healing**: at start-up, or on `repair`, an invalid on-disk suffix is copied into a quarantine table (kept as evidence of the tampering), truncated, and re-synced from the quorum.
* **Escrow release** (`escrow_release`): the validator requires the record to be committed, the ephemeral key to match the hash in the signed record, and the recipient's certificate to still be valid. It responds with its share encrypted to the session's ephemeral ML-KEM key, signed with `pqtrace/escrow-release/v1`.

## Watermark payload

```
channel word (96 bits) = whiten_K( wm_id[64] || CRC32("pqtrace-wm/v1" || wm_id) )
```

`K` is the organisation watermark key. The keyed permutations, dithers and masks are derived from `K` with SHAKE-256 (a portable, numpy-independent Fisher–Yates). Decoders produce soft evidence per bit and use Chase-II decoding with erasures (up to 16 test positions). The CRC selects the right geometric hypothesis. The ledger commitment is the final arbiter.

## Evidence bundle

`type, generated_at, leaked_file{name, sha3_256, size}, watermark{engine, wm_id, layer statistics}, exact_copy_match, attribution{recipient, doc_id, sender, session_id, times, block}, ledger{decryption_record, decryption_receipt, document_registration: each {tx, proof{header, merkle_proof, commit_qc}}, validator_observations}, certificates, genesis, investigator{subject, cert}, investigator_signature`.

`verify_evidence` checks:

1. the genesis is signed by the pinned root;
2. each proof's Merkle path reaches a header whose hash carries a valid quorum of ML-DSA commit votes from the genesis validator set;
3. the recipient's certificate chains to the root and their ML-DSA signature on the record verifies;
4. the sender registered the document with the recipient on its list;
5. the extracted watermark id opens the signed commitment;
6. optionally, re-extracts the watermark from the supplied file;
7. the investigator's signature verifies.
