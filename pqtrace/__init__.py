"""PQ-Trace: post-quantum forensic attribution for multi-recipient encrypted documents.

Broadcast-encrypt / individually-decrypt distribution in which every decryption
is (1) gated by a ledger commit, (2) signed by the recipient with ML-DSA,
(3) recorded on a permissioned BFT ledger, and (4) produces a uniquely
fingerprinted, visually identical copy whose watermark traces back to the
signed ledger record.
"""

__version__ = "1.0.0"
