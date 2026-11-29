# Roadmap: M.Tech Thesis and IEEE Publication on PQ-Trace

**Candidate:** Aditya Raj Pathak (M.Tech)
**Prepared:** 29 November 2026
**Project base:** PQ-Trace v1.0, branch `claude/adoring-hypatia-i34vic` (PR #1)

> This roadmap turns the PQ-Trace prototype built in the earlier session into
> (a) an M.Tech thesis and (b) at least one IEEE paper. Dates assume thesis
> submission at the end of May 2027. Shift the Gantt chart to match your
> department's deadlines and your supervisor's review calendar.

---

## 0. Where the project stands today

The earlier session built **PQ-Trace**, a working prototype for *cryptographic
attribution and immutable decryption provenance for multi-recipient encrypted
documents, post-quantum throughout, air-gapped*.

| Component | What exists | Code |
|---|---|---|
| Post-quantum crypto core | ML-KEM-1024 / ML-DSA-87 (FIPS 203/204), AES-256-GCM, HKDF-SHA3, Shamir GF(2⁸), passphrase keystore, power-on self-tests | `pqtrace/crypto/` |
| Offline PKI | ML-DSA-87 root CA, JSON certificates, roles, revocation | `pqtrace/identity/` |
| Ledger-gated escrow | CEK = HKDF(R ‖ E). R is wrapped per recipient. E is split 3-of-4 across validators and released only after a recipient-signed `DECRYPT_RECORD` commits | `pqtrace/workflow/`, `pqtrace/ledger/node.py` |
| PQ-BFT ledger | n = 3f+1 two-phase locking BFT (HotStuff/Tendermint family), ML-DSA quorum certificates, SHA3 Merkle trees, audit, quarantine, self-healing | `pqtrace/ledger/` |
| Forensic watermarks | Text/DOCX (zero-width + keyed homoglyphs + line-end parity, Chase-II soft decoding), PDF micro-kerning, image DCT-QIM with geometric search | `pqtrace/watermark/` |
| Forensics | Trace a leaked copy to a signed evidence bundle; offline 7-check verification with only the root fingerprint | `pqtrace/forensics/` |
| Tooling | `pqtrace` CLI, multi-process demo with 4 leaks and 2 rogue admins, wheelhouse builder | `pqtrace/cli.py`, `scripts/` |
| Tests | **52 tests, all passing** (re-run 29 Nov 2026: Python 3.13, cryptography 50.0.2, 17.5 s) | `tests/` |
| Docs | README, architecture, threat model | `docs/` |

**What is missing before this becomes a thesis or a paper.** These gaps drive the plan below.

1. **No literature review or positioning.** The novelty claims have not yet been checked against prior work.
2. **No benchmark harness.** The prototype is tested for correctness, not measured for performance or robustness. There are no curves, tables, or confidence intervals.
3. **No baselines.** There is no comparison with classical crypto (Ed25519/ECDSA/X25519) or with other watermarking schemes.
4. **Single-machine evaluation only.** All four validators run on localhost, so the latency figures are not realistic.
5. **Small synthetic samples.** Evaluation needs standard datasets.
6. **No formal security argument.** There are no security definitions, proofs, or protocol model.
7. **Unclear personal contribution.** An examiner will ask what *you* designed. The Phase 3 enhancements and the evaluation are where your own contribution is most visible.

> Note: PR #2 (`claude/laughing-clarke-5bqf9l`, *CyberShield*, a cash-out
> location predictor) came from a **different** session and solves a different
> problem. Keep it out of this thesis. It could become a separate paper later.

---

## 1. The roadmap at a glance

```mermaid
flowchart TD
    A["PQ-Trace v1.0 prototype<br/>~5k LOC · 52 tests passing"] --> P0["P0 · Freeze & reproduce baseline<br/>(tag v1.0-baseline)"]
    P0 --> P1["P1 · Literature review<br/>gap matrix · RQs · title"]
    P0 --> P2["P2 · Formalise<br/>system/threat model · security definitions"]
    P1 --> P3["P3 · Research enhancements<br/>(your novelty: pick 1–2)"]
    P2 --> P3
    P3 --> P4["P4 · Experimental evaluation<br/>bench/ harness · datasets · baselines"]
    P4 --> P5["P5 · IEEE conference paper<br/>6–8 pp · submit by Wk 17"]
    P4 --> P6["P6 · Thesis chapters<br/>written in parallel from Wk 9"]
    P5 --> P6
    P6 --> P7["P7 · Review · similarity check<br/>supervisor sign-off · submit"]
    P7 --> P8["P8 · Viva<br/>slides · live demo · Q&A drill"]
    P5 --> P9["P9 · Journal extension<br/>IEEE Access / TDSC / TIFS"]
    P8 --> P9

    classDef out fill:#e8f5e9,stroke:#2e7d32;
    class P5,P7,P9 out;
```

**Outputs:** (1) M.Tech thesis, (2) IEEE conference paper, (3) extended IEEE
journal paper, and optionally (4) a short paper on the text-watermark decoder.

---

## 2. Timeline (26 weeks, Dec 2026 – May 2027, plus the journal afterwards)

```mermaid
gantt
    title PQ-Trace thesis and IEEE paper plan
    dateFormat  YYYY-MM-DD
    axisFormat  %d %b
    section Foundation
    P0 Baseline freeze and reproduction      :p0, 2026-12-01, 14d
    P1 Literature review and gap analysis    :p1, 2026-12-01, 42d
    P2 Formal models and problem statement   :p2, 2026-12-15, 35d
    Synopsis or proposal to supervisor       :milestone, m0, 2027-01-11, 0d
    section Research
    P3 Enhancements for novelty              :p3, 2027-01-04, 56d
    P4 Benchmark harness and experiments     :p4, 2027-01-18, 63d
    section Writing
    P5 Conference paper drafting             :p5, 2027-02-22, 35d
    Submit conference paper                  :milestone, m1, 2027-03-29, 0d
    P6 Thesis chapters                       :p6, 2027-02-01, 105d
    Mid-term review or progress seminar      :milestone, m2, 2027-03-08, 0d
    P7 Review, similarity check, submission  :p7, 2027-05-10, 21d
    Thesis submission                        :milestone, m3, 2027-05-31, 0d
    section Defence and extension
    P8 Viva preparation                      :p8, 2027-05-24, 28d
    P9 Journal extension                     :p9, 2027-06-14, 70d
    Submit journal paper                     :milestone, m4, 2027-08-23, 0d
```

| Week | Hard checkpoint |
|---|---|
| Wk 2 (14 Dec) | Baseline tagged, demo reproduced, one-page summary of every module written in your own words |
| Wk 6 (11 Jan) | Title, research questions and scope approved by supervisor; 40+ papers in the gap matrix |
| Wk 10 (8 Feb) | Enhancement prototype working; `bench/` harness produces the first CSV results |
| Wk 14 (8 Mar) | Core experiments (E1–E7) done; paper figures drafted; mid-term review |
| Wk 16 (22 Mar) | All experiments E1–E12 done; paper figures frozen |
| Wk 17 (29 Mar) | **Conference paper submitted** (match the actual CFP deadline) |
| Wk 23 (10 May) | Complete thesis draft to supervisor |
| Wk 26 (31 May) | **Thesis submitted** |
| Aug 2027 | **Journal paper submitted** |

---

## 3. Phase-by-phase plan

### P0: Freeze and reproduce the baseline (Wk 1–2)

- [ ] Merge PR #1 into `main` (or agree with your supervisor which branch is canonical). Tag it `v1.0-baseline`.
- [ ] Re-run `python3 -m pytest -q` and `bash scripts/demo.sh`. Keep `demo-run/` and the terminal log as baseline evidence for the thesis appendix.
- [ ] Pin the environment: Python version, `cryptography` (bundled OpenSSL) version, and OS. Save it as `docs/ENVIRONMENT.md`.
- [ ] **Understand the code.** For each package (`crypto`, `identity`, `ledger`, `watermark`, `workflow`, `forensics`), write a one-page summary in your own words: purpose, key functions, data structures, and the one design decision you would defend. These pages become the raw material for Chapters 5 and 6.
- [ ] Draw the architecture, sequence, key-schedule, block-structure and consensus-phase diagrams yourself (draw.io / TikZ). They are thesis figures 1–5.

**Exit criterion:** you can explain the end-to-end flow on a whiteboard without notes.

### P1: Literature review and gap analysis (Wk 1–6)

- [ ] Set up Zotero (or Mendeley) with one collection per theme (see §5).
- [ ] Read and annotate 40–60 papers. Prioritise IEEE/ACM/Springer/USENIX venues and NIST standards.
- [ ] Build the **gap matrix** (§5.2). It becomes Table 3.x in the thesis and the related-work table in the paper.
- [ ] Write the problem statement, research questions and objectives (§4). Get supervisor approval.

**Exit criterion:** a 2–3 page synopsis with title, RQs, gap matrix and planned contributions is approved.

### P2: Formalise the problem (Wk 3–7)

- [ ] **System model:** actors, trust assumptions, communication model (partial synchrony for BFT).
- [ ] **Threat model:** formalise `docs/THREAT_MODEL.md` with explicit adversary capabilities: malicious recipient, colluding recipients, ≤ f Byzantine validators, rogue administrator, network adversary, and a harvest-now-decrypt-later quantum adversary.
- [ ] **Security properties as definitions or games.** State each property precisely:
  - *Accountability (non-bypassability):* no plaintext without a committed, recipient-signed record.
  - *Framing resistance:* no party can produce a copy attributed to an honest recipient, except with probability ≈ 2⁻⁶⁴.
  - *Ledger integrity:* committed records cannot be altered or erased if at most f validators are faulty.
  - *Confidentiality:* even all validators together cannot decrypt, because they never see R.
  - *Verifiability:* evidence can be checked offline using only the root fingerprint.
- [ ] Write a **proof sketch** for each property. These reduce to ML-KEM IND-CCA, ML-DSA EUF-CMA, SHA3 collision and preimage resistance, AES-GCM AEAD security, Shamir threshold secrecy, and BFT safety.
- [ ] *(Recommended, see N3)* Model the decrypt–record–escrow protocol in **Tamarin** or **ProVerif** and prove the accountability lemma automatically.

**Exit criterion:** the definitions and proof sketches form a draft of Thesis Chapter 7 and Paper §VI.

### P3: Research enhancements, your novelty (Wk 5–13)

Pick **one or two** items from the menu in §7 and agree them with your supervisor.
Recommended: **N6** (realistic multi-machine evaluation, needed for credible
numbers) plus **N3** (formal verification) for a security venue, **or** N1/N2
for a forensics/multimedia venue.

- [ ] Implement on a feature branch with tests. Keep a **contribution log** (§11) of what you designed and changed.
- [ ] Keep all 52 existing tests green and add tests for every new feature.

**Exit criterion:** enhancement merged, tested, and producing measurable results in P4.

### P4: Experimental evaluation (Wk 7–16)

- [ ] Create the `bench/` harness (§10). Each experiment writes raw CSV to `results/`, and one command regenerates every figure.
- [ ] Run experiments E1–E12 (§6) on documented hardware. Report means with 95 % confidence intervals over ≥ 30 runs and fix the random seeds.
- [ ] Unset `PQTRACE_FAST_KDF` for any timing that includes the keystore. It is a demo-only speed-up (2 000 vs 600 000 PBKDF2 iterations).
- [ ] Draft the results tables and figures, and write one paragraph per figure answering: what was measured, what it shows, and why.

**Exit criterion:** every RQ has at least one figure or table that answers it.

### P5: IEEE conference paper (Wk 12–17)

- [ ] Choose a venue (§9.3) with a deadline in March–April 2027. Read 3–5 recent papers from that venue to calibrate scope and style.
- [ ] Write in Overleaf with `\documentclass[conference]{IEEEtran}`, following the page budget in §9.1.
- [ ] Order of writing: figures and tables → design → evaluation → security analysis → related work → introduction → abstract → title.
- [ ] Have the supervisor review it, plus one peer as a "hostile reviewer". Run the similarity check. Add the AI-use disclosure (§11).
- [ ] Submit, then release the artifact (GitHub release + Zenodo DOI) if the venue allows it.

### P6: Thesis writing (Wk 9–24, in parallel)

- [ ] Get the **university thesis template and format rules** (margins, fonts, front matter, binding) *before* writing. Use LaTeX if allowed.
- [ ] Write chapters in this order: 4 → 5 → 6 → 8 → 7 → 3 → 2 → 9 → 1 → 10 → abstract. Structure is in §8.
- [ ] Send one chapter to the supervisor every 1–2 weeks. Don't save it all for the end.

### P7: Review, similarity check and submission (Wk 23–26)

- [ ] Run the similarity check through the library (Turnitin / iThenticate / DrillBit). Under the UGC 2018 plagiarism regulations, up to 10 % similarity is "Level 0", but your institute may set its own threshold. Ask how your own published paper is treated in the check.
- [ ] Proof-read for consistent notation, figure and table numbering, and reference formatting (IEEE style throughout).
- [ ] Complete the certificates and declarations, then get supervisor and HoD sign-off. Submit.

### P8: Viva preparation (Wk 25–29)

- [ ] Prepare 20–25 slides: problem, why PQ, architecture, protocol, two key results, limitations, future work.
- [ ] Rehearse a **live demo** (`scripts/demo.sh`) and record a backup video in case the live run fails.
- [ ] Drill the question bank in §12.

### P9: Journal extension (Jun–Aug 2027)

- [ ] Extend the conference paper with full proofs or the Tamarin model, the full evaluation, ablations, and the second enhancement.
- [ ] IEEE journals usually expect **substantial new content** (often quoted as ≥ 30 %; check the target journal's policy). Cite the conference version and explain the differences in the cover letter.

---

## 4. Research framing

### 4.1 Candidate titles

- **Thesis:** *PQ-Trace: A Post-Quantum, Ledger-Gated Framework for Accountable Decryption and Forensic Attribution of Leaked Multi-Recipient Documents*
- **Conference paper:** *Ledger-Gated Decryption: Post-Quantum Accountable Access and Leak Attribution for Confidential Documents*
- **Journal paper:** *PQ-Trace: Byzantine-Fault-Tolerant, Post-Quantum Provenance and Framing-Resistant Forensic Watermarking for Insider-Leak Attribution*

### 4.2 Problem statement (draft)

> Organisations distribute sensitive documents to many insiders. When a copy
> leaks, existing systems cannot reliably prove *who* leaked it. Access logs
> can be edited by privileged administrators, logging can be bypassed, simple
> watermarks are stripped or forged, and the cryptography in use (RSA/ECC) is
> vulnerable to future quantum computers. This work designs and evaluates a
> system in which decryption is *cryptographically impossible* without first
> committing a non-repudiable, recipient-signed record to a Byzantine-fault-
> tolerant ledger. Every decrypted copy carries a per-session forensic
> watermark bound to that record, so a leaked copy can be attributed with
> offline-verifiable evidence, using only NIST post-quantum primitives and no
> external service.

### 4.3 Research questions

| RQ | Question | Answered by |
|---|---|---|
| RQ1 | Can decryption be made conditional on an immutable, non-repudiable record without trusting any single administrator, and stay secure against quantum adversaries? | P2 definitions/proofs, E10, E12 |
| RQ2 | Can a per-session watermark be bound to that record so that leaks are attributable and framing is infeasible? | P2 framing proof, E9 |
| RQ3 | What does a fully post-quantum design (ML-KEM-1024 / ML-DSA-87, including BFT votes) cost compared with classical primitives? | E1–E4 |
| RQ4 | How robust and imperceptible are the blind watermark engines under realistic laundering, and what are their false-positive rates? | E5–E9, E11 |
| RQ5 | Can a third party verify attribution offline with only a pinned root fingerprint, and does verification reject forged evidence? | E12, `test_forged_evidence_rejected` |

### 4.4 Objectives

1. Design a ledger-gated threshold key-escrow protocol for multi-recipient documents.
2. Build a permissioned post-quantum BFT ledger with tamper audit and self-healing.
3. Design multi-format blind forensic watermarking bound to signed decryption records.
4. Produce offline-verifiable forensic evidence bundles.
5. Analyse security formally and evaluate performance and robustness experimentally.

### 4.5 Claimed contributions

Validate each claim against the literature in P1 and reword it if prior work overlaps.

- **C1 · Ledger-gated decryption.** CEK = HKDF(R ‖ E), where R is wrapped per recipient with ML-KEM and E is Shamir-shared among validators. E is released only for a *committed*, recipient-signed record. The protocol fails closed, and even a coalition of all validators cannot decrypt.
- **C2 · Watermark–record binding with framing resistance.** The ledger stores only SHA3(tag ‖ session ‖ wm_id) inside the signed record. The extracted id must open this commitment.
- **C3 · Fully post-quantum BFT ledger.** ML-DSA-87 quorum certificates, SHA3 Merkle proofs, and audit, quarantine and resync against rogue administrators.
- **C4 · Multi-format blind forensic watermarking.** Text/DOCX with three redundant layers and Chase-II soft decoding, PDF micro-kerning, and image DCT-QIM with ledger-assisted geometric search.
- **C5 · Offline-verifiable evidence bundle.** Seven independent checks under a pinned root, for chain of custody.
- **C6 · Your Phase 3 enhancement(s) and the evaluation.** These are the clearest evidence of your own contribution.

---

## 5. Literature review plan

### 5.1 Themes and seed references

Verify every reference on IEEE Xplore, the ACM DL or Google Scholar before citing it, then follow their citations forwards and backwards.

| # | Theme | Seed references (starting points) |
|---|---|---|
| T1 | Post-quantum cryptography | NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), Aug 2024; NIST IR 8547 (PQC transition); NSA CNSA 2.0 (2022); CRYSTALS-Kyber and Dilithium papers; PQ migration surveys |
| T2 | Traitor tracing and broadcast encryption | Chor, Fiat, Naor, "Tracing Traitors" (CRYPTO 1994); Fiat, Naor, "Broadcast Encryption" (CRYPTO 1993); Boneh, Franklin (traitor tracing); PQ / lattice traitor tracing |
| T3 | Accountable decryption and key escrow | M. D. Ryan, "Making Decryption Accountable" (Security Protocols Workshop 2017) and its follow-ups; Shamir, "How to Share a Secret" (CACM 1979); threshold cryptography; accountable key escrow |
| T4 | Tamper-evident logs, blockchain provenance and BFT | Castro, Liskov, PBFT (OSDI 1999); Yin et al., HotStuff (PODC 2019); Buchman et al., Tendermint (2018); Androulaki et al., Hyperledger Fabric (EuroSys 2018); Certificate Transparency (RFC 6962); ProvChain (CCGRID 2017); blockchain audit logs and PQ blockchain surveys |
| T5 | Digital watermarking and fingerprinting | Cox et al., spread-spectrum watermarking (IEEE TIP 1997); Chen, Wornell, QIM (IEEE Trans. IT 2001); Boneh, Shaw, collusion-secure codes (IEEE Trans. IT 1998); Tardos codes (STOC 2003); Petitcolas et al., StirMark attacks (1998); deep watermarking (HiDDeN, ECCV 2018; StegaStamp, CVPR 2020) |
| T6 | Text and document watermarking | Zero-width and homoglyph text watermarking; FontCode (ACM TOG 2018); PDF and DOCX watermarking; Chase decoding (IEEE Trans. IT 1972) |
| T7 | Insider threat and data-leak prevention | DLP surveys; insider-threat detection; document-leak forensics; digital-evidence admissibility and chain of custody |

### 5.2 Gap matrix (thesis Table 3.x, paper Table I)

Fill one row per closely related paper or system. A ✓ in every column should appear only in the PQ-Trace row.

| Work | PQ-secure | Multi-recipient, encrypt once | Decrypt-time per-session mark | Logging cannot be bypassed | BFT / no single admin | Framing-resistant | Offline-verifiable evidence | Air-gapped | Formats |
|---|---|---|---|---|---|---|---|---|---|
| *paper A* | | | | | | | | | |
| *paper B* | | | | | | | | | |
| **PQ-Trace** | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | txt, docx, pdf, img |

---

## 6. Experimental evaluation plan

| ID | Question | Independent variables | Metrics | Baseline / comparison | Output |
|---|---|---|---|---|---|
| E1 | Cost of PQ primitives | ML-KEM-768/1024, ML-DSA-65/87 | keygen/encaps/decaps/sign/verify time; key, ciphertext and signature sizes | X25519, Ed25519, ECDSA-P256, RSA-3072, used **only** inside the benchmark script | Table |
| E2 | Envelope scaling | recipients N ∈ {1, 5, 10, 50, 100, 500, 1000}; size 10 KB – 100 MB | encryption time, header bytes, per-recipient overhead | — | Line plots |
| E3 | Ledger performance | validators n ∈ {4, 7, 10, 13}; block size; offered load; RTT 1/10/50 ms (`tc netem`) | commit latency p50/p95, throughput (tx/s), bytes per block (QC size) | ML-DSA-87 vs ML-DSA-65 vs an Ed25519-vote ablation | Plots, CDFs |
| E4 | End-to-end decryption latency | document type and size | stacked breakdown: sign record, wait for commit, escrow release, decaps, AES decrypt, watermark embed, receipt | — | Stacked bar |
| E5 | Imperceptibility | images (Kodak, USC-SIPI, BOSSbase subset), PDFs, text | PSNR, SSIM (optionally LPIPS), PDF render Δ, text render diff | `invisible-watermark` (DWT-DCT) library | Table + example crops |
| E6 | Image robustness | JPEG Q 10–100, crop 10–90 %, scale 0.3–1.5, noise σ, brightness, rotation 0–5°, screenshot pipeline | detection rate, bit error rate | same baseline; plain QIM without geometric search | Curves |
| E7 | Text robustness | excerpt length 200–5000 chars × {none, strip zero-width, normalise homoglyphs, both, whitespace}; corpora such as Wikipedia or Enron e-mail | detection rate | single-layer zero-width scheme | Heatmap |
| E8 | PDF robustness | re-save, page extraction and reordering, metadata strip, re-distill (Ghostscript) | detection rate | — | Table |
| E9 | False positives | ≥ 10⁵ unmarked files, wrong keys, other sessions | empirical FPR vs the theoretical 2⁻⁶⁴ (plus CRC) bound | — | Table |
| E10 | Insider tamper and fault tolerance | admin edits or erases records on k validators, k = 1 … f+1; crashed leader; f crashed | detection time, heal time, attribution unaffected (k ≤ f), expected failure at k = f+1 | — | Table + timeline |
| E11 | Ablations | remove Chase decoding / geometric search / each text layer | detection-rate drop | full system | Bar chart |
| E12 | Evidence verification | genuine vs forged bundles (edited recipient, swapped proof, wrong root) | verification time, rejection rate, bundle size | — | Table |

**Methodology rules**

- Report CPU, RAM, OS, Python and OpenSSL versions, and whether validators run on one host, on several VMs, or in containers.
- Use ≥ 30 repetitions with mean ± 95 % CI, fixed seeds, and warm-up runs discarded.
- Store raw data in `results/*.csv`. Every figure must be reproducible with a single command such as `make figures`.
- Be honest about the limits already documented in the threat model (rotation, OCR/retyping, re-distilling, collusion). Show them as negative results; reviewers reward this.

---

## 7. Menu of research enhancements (choose 1–2)

| ID | Enhancement | Closes which gap | Effort | Best venue fit |
|---|---|---|---|---|
| N1 | **Collusion-resistant fingerprinting** (Tardos codes) on the payload layer | Several recipients averaging or comparing copies | Medium–high | TIFS, WIFS |
| N2 | **Rotation- and scale-invariant image watermark** (sync template, log-polar, or rational dither modulation) | No rotation robustness, gain attacks | Medium | TIFS, ICASSP, WIFS |
| N3 | **Formal verification** of the decrypt–record–escrow protocol in Tamarin or ProVerif | No formal proof | Medium (learning curve) | TDSC, Access, TrustCom |
| N4 | Deep-learning watermark for print-scan and screen-camera (StegaStamp-style) as an optional engine | Print-and-scan, camera capture | High | TIFS, TMM |
| N5 | PKCS#11 HSM or smart-card keystore; TEE-attested client | Trusted-client assumption | Medium | TDSC |
| N6 | **Multi-machine deployment and WAN evaluation** (Docker or VMs, `tc netem`), scaling to n = 13 | Single-host numbers | Low–medium | **Needed for any venue** |
| N7 | SLH-DSA (FIPS 205) root CA or hybrid mode for crypto diversity | Single-assumption risk | Low | Access |

**Recommendation:** N6 (mandatory) + N3 for the first paper. Then add N1 or N2
for the journal version, and list the rest as future work.

---

## 8. Thesis structure

Target length is 100–130 pages including front matter. Follow your
university's template for everything in the front matter.

| Part | Content | Pages | Source material in the repo |
|---|---|---|---|
| Front matter | Title page, certificate, declaration, acknowledgement (with AI-use disclosure), abstract, contents, lists of figures, tables and abbreviations | 10–12 | — |
| **Ch 1 Introduction** | Motivation (insider leaks, harvest-now-decrypt-later, admin-editable logs), problem statement, RQs, objectives, contributions, thesis organisation | 8–10 | README intro |
| **Ch 2 Background** | Lattice PQC (ML-KEM, ML-DSA), AES-GCM, HKDF, SHA3/SHAKE; Shamir sharing; BFT consensus and quorum certificates; Merkle trees; watermarking theory (DCT, QIM, spread spectrum, ECC, Chase decoding); text encoding (Unicode, zero-width, homoglyphs) | 12–15 | `crypto/`, `watermark/payload.py` |
| **Ch 3 Literature Review** | Themes T1–T7, gap matrix, summary of gaps | 12–15 | P1 output |
| **Ch 4 System Model, Threat Model and Requirements** | Actors and trust, adversary model, functional and security requirements, design goals | 8–10 | `docs/THREAT_MODEL.md`, README traceability table |
| **Ch 5 Proposed Framework: PQ-Trace** | Architecture; envelope and key schedule; ledger-gated escrow protocol; transactions; PQ-BFT consensus; watermark engines (text, DOCX, PDF, image) and payload; forensic trace and evidence bundle | 20–25 | `docs/ARCHITECTURE.md`, all packages |
| **Ch 6 Implementation** | Technology stack, module design, CLI, deployment (air-gapped wheelhouse), testing strategy (52+ tests), your enhancements | 8–10 | `pqtrace/`, `scripts/`, `tests/` |
| **Ch 7 Security Analysis** | Definitions, theorems and proof sketches for accountability, framing resistance, integrity, confidentiality and verifiability; Tamarin/ProVerif results if N3; attack-by-attack discussion | 8–12 | P2 output |
| **Ch 8 Results and Discussion** | Setup; E1–E12 with figures and tables; discussion per RQ; comparison with baselines | 15–20 | P4 output |
| **Ch 9 Limitations** | Trusted client, shared watermark key, collusion, text capacity, image rotation, PDF re-distilling, clock skew | 4–6 | Threat model, "assumptions and limitations" |
| **Ch 10 Conclusion and Future Work** | Answers to the RQs, contributions recap, future work (N-items not done) | 3–4 | — |
| References | IEEE style, 60–90 references | 6–8 | Zotero |
| Appendices | A: CLI reference; B: transaction and evidence-bundle schemas; C: test catalogue; D: demo transcript; E: publications from this thesis | 10–15 | README, `docs/` |

**Figures to produce:** architecture; end-to-end sequence diagram; key schedule;
envelope format; block and QC structure; consensus phases; escrow-release flow;
watermark pipeline per medium; payload/ECC diagram; evidence-bundle structure;
all E1–E12 plots; and example original vs marked copies for imperceptibility.

---

## 9. IEEE publication plan

### 9.1 Paper P1: conference (6–8 pages, IEEE two-column)

Core story: **C1 + C2 + C3**, ledger-gated accountable decryption with
framing-resistant attribution, fully post-quantum. The watermark engines
support the story but are not its centre.

| Section | Content | Budget (6 pp) |
|---|---|---|
| Abstract + Index Terms | Problem, approach, 2–3 headline numbers | 0.2 |
| I. Introduction | Motivation, gap, contributions as a bulleted list | 0.75 |
| II. Related Work | Themes T2–T5 condensed, gap table | 0.5 |
| III. System and Threat Model | Actors, adversary, goals | 0.5 |
| IV. PQ-Trace Design | Key schedule, ledger-gated escrow, PQ-BFT, watermark binding, evidence | 1.75 |
| V. Security Analysis | Properties and proof sketches (Tamarin result if N3) | 0.6 |
| VI. Implementation and Evaluation | E1, E3, E4, E6/E7 headline results, E10 | 1.3 |
| VII. Limitations and Conclusion | | 0.4 |
| References | 25–35 | per venue rules |

### 9.2 Papers P2 (journal) and P3 (optional short paper)

- **P2, journal:** the full system, complete proofs or the Tamarin model, E1–E12, ablations, plus N1 or N2. Typically 12–16 pages (IEEE Access) or the journal's limit.
- **P3, optional:** *soft-decision decoding of self-synchronising homoglyph and zero-width text watermarks*, built on the text engine and E7/E11. Fits IEEE Signal Processing Letters (4 pages + references) or IEEE WIFS.

### 9.3 Candidate venues

Always confirm the deadline, page limit, IEEE Xplore indexing and fees on the
**official CFP page**. Avoid predatory conferences that only claim IEEE
association; prefer IEEE-organised events, or IEEE section-sponsored events
whose earlier proceedings appear in Xplore.

| Venue | Type | Fit | Notes |
|---|---|---|---|
| IEEE INDICON / IEEE CONECCT / other IEEE India Council-sponsored conferences | Conference | Good first paper | Regional flagships with Xplore proceedings |
| IEEE ICBC (Blockchain and Cryptocurrency) | Conference | Ledger, BFT, provenance angle | Competitive |
| IEEE TrustCom | Conference | Trust and security systems | |
| IEEE CSR (Cyber Security and Resilience) | Conference | Insider threat, resilience | |
| IEEE WIFS (Workshop on Information Forensics and Security) | Workshop | Watermarking and forensics | Good for P3 |
| **IEEE Access** | Journal (open access) | Full system, P2 | Fast review; article processing charge applies, so check the current amount |
| IEEE Transactions on Dependable and Secure Computing (TDSC) | Journal | System + formal security | Very selective; needs N3 + N6 |
| IEEE Transactions on Information Forensics and Security (TIFS) | Journal | Forensic attribution, watermarking | Very selective; needs N1 or N2 |
| IEEE Signal Processing Letters | Letter | P3 text decoder | 4 pages |

### 9.4 Submission checklist

- [ ] Correct template: `IEEEtran` conference or journal class, or the IEEE Access template.
- [ ] Anonymised if the review is double-blind (no names, no repo URL, self-citations in the third person).
- [ ] Vector figures (PDF/SVG), readable at column width; colour-blind-safe palettes.
- [ ] BibTeX with `IEEEtran.bst`; every reference verified.
- [ ] Similarity check passed; AI-use disclosure in the Acknowledgment (§11).
- [ ] ORCID iDs for all authors. The supervisor is normally a co-author; agree the author order early.
- [ ] Artifact: tagged GitHub release with a Zenodo DOI, and a README explaining how to reproduce each figure.
- [ ] Camera-ready: IEEE PDF eXpress check and electronic copyright form (eCF).

---

## 10. Repository layout for research artifacts

```
pqtrace/            system code (existing)
tests/              unit, integration and end-to-end tests (existing, 52)
scripts/            demo and attack simulators (existing)
bench/              NEW: one script per experiment (bench_crypto.py, bench_envelope.py,
                    bench_ledger.py, bench_e2e.py, bench_wm_image.py, bench_wm_text.py,
                    bench_wm_pdf.py, bench_fpr.py, bench_tamper.py, bench_evidence.py)
deploy/             NEW: docker-compose / VM scripts for multi-host validators (N6)
models/             NEW: Tamarin/ProVerif protocol model (N3)
datasets/README.md  NEW: how to fetch Kodak / USC-SIPI / BOSSbase / text corpora (don't commit large data)
results/            NEW: raw CSV + environment manifest per run
figures/            NEW: generated plots (make figures)
paper/              NEW: IEEEtran LaTeX for P1 (and p2/ later)
thesis/             NEW: university-template LaTeX, one file per chapter
docs/               architecture, threat model, this roadmap, ENVIRONMENT.md, CONTRIBUTION_LOG.md
```

---

## 11. Academic integrity and AI-use disclosure

The prototype was built with an AI coding assistant (Claude Code), and the git
history records this. That is acceptable in most places **if it is handled openly**:

1. **Disclose it.** IEEE's author policy requires that the use of AI-generated content (text, figures, images, code) in an article be disclosed, usually in the Acknowledgment, and AI tools cannot be listed as authors. Check your institute's thesis policy too, and follow whichever is stricter.
2. **Own every decision.** In the viva you must be able to explain and defend any line, parameter or design choice: why ML-KEM-1024, why 3-of-4, why HKDF(R ‖ E), why commit before release. The P0 module summaries are your preparation for this.
3. **Write in your own words.** Use AI for feedback, proof-reading or brainstorming only as far as your institute allows. Don't submit generated prose as your own writing.
4. **Keep `docs/CONTRIBUTION_LOG.md`** with dated entries of what *you* designed, implemented, measured and wrote (enhancements, benchmark harness, datasets, analysis, proofs). It is your evidence of personal contribution, and the material for the thesis's "contributions" section.
5. **Cite tools and standards.** Cite NIST FIPS documents, the `cryptography`/OpenSSL libraries, and the datasets with their licences.

---

## 12. Risk register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Prior work overlaps the claimed novelty (accountable decryption, blockchain DRM, document watermarking) | Medium | High | Do the review early (P1); position the work as the *combination* of ledger gating, PQ, framing-resistant binding and evaluation; reword C1–C5 |
| Reviewers attack the "trusted client" assumption | High | Medium | State it upfront; discuss TEE/attestation; optionally N5; the ledger still records every decryption |
| Single-host numbers are not credible | High | High | N6 multi-VM evaluation with `tc netem` |
| Synthetic test samples look weak | Medium | Medium | Standard datasets (Kodak, USC-SIPI, BOSSbase, text corpora) |
| Watermark weaknesses (rotation, OCR, collusion) | Certain | Medium | Report them honestly with ablations; N1/N2; future work |
| Timeline slips | Medium | High | The paper deadline is a hard gate; write the thesis in parallel from Wk 9; send chapters every 1–2 weeks |
| Cannot defend AI-assisted code in viva | Medium | High | P0 module summaries, weekly code walkthroughs, contribution log |
| Library or API drift (ML-KEM/ML-DSA APIs) | Low | Medium | Pin versions, keep the wheelhouse, record `docs/ENVIRONMENT.md` |

**Viva question bank (prepare an answer for each):** Why post-quantum now? Why
ML-KEM-1024 and not 768? What if f+1 validators collude? Can validators decrypt?
What if the recipient modifies the client? How do you prevent framing? Why BFT
and not Raft or a public blockchain? What is the size and latency overhead of
ML-DSA quorum certificates? How was the watermark false-positive rate measured?
What defeats your watermark? How does a court verify the evidence? What exactly
did *you* contribute?

---

## 13. Supervisor cadence

- **Weekly:** 30-minute meeting with a one-page update: done, results, blockers, next week.
- **Every 2 weeks:** one thesis chapter or paper section submitted for comments.
- **Milestone reviews:** synopsis (Wk 6), mid-term (Wk 14), paper submission (Wk 17), full draft (Wk 23), pre-submission seminar (Wk 25).

---

## 14. Next 14 days: concrete checklist

- [ ] Merge PR #1 into `main` and tag `v1.0-baseline`. Keep PR #2 (CyberShield) out of this thesis.
- [ ] Re-run the tests and the demo; archive the logs.
- [ ] Write the one-page summary for each of the 6 packages in your own words.
- [ ] Get the university thesis template, format rules and submission dates, and adjust the Gantt chart.
- [ ] Set up Zotero and two Overleaf projects (thesis template, IEEEtran paper).
- [ ] Collect the first 20 papers across T1–T7 and start the gap matrix.
- [ ] Draft the problem statement and RQs (§4) and confirm the title and scope with your supervisor.
- [ ] Choose the enhancement(s) from §7.
- [ ] Shortlist two conferences with deadlines in March–April 2027.
- [ ] Start `docs/CONTRIBUTION_LOG.md`.
