"""Blind, keyed DCT-domain QIM watermark for raster images.

Embedding (luminance only, so colour is untouched):
* The image is cut into 8x8 blocks; blocks are grouped into a 16x16 *tile*
  of cells, repeated across the image. A keyed permutation assigns each cell
  one bit of the 96-bit channel word (2-3 cells per bit per tile) plus a
  keyed sign mask.
* Five mid-frequency DCT coefficients of every active block are quantised
  onto a dithered lattice (dither-modulation QIM, step Delta) that encodes
  the cell's bit. Mid frequencies survive JPEG quantisation, while the
  perturbation (~42 dB PSNR) is below the visibility threshold.
* Near-white / near-black blocks are skipped (no clipping artefacts on paper
  backgrounds); an embed-clip-reembed loop compensates residual clipping.

Extraction is blind (no original needed) and searches geometry:
* all 64 block-grid offsets (arbitrary crops),
* all 256 cyclic tile phases (crops by whole blocks) - done with one matrix
  product per offset,
* optional rescale hypotheses taken from ledger receipts (screenshots,
  resized copies), followed by Chase soft-decision decoding.
"""

from __future__ import annotations

import io
import math
from dataclasses import dataclass, field

import numpy as np
from PIL import Image

from . import payload as P

B = 8
T = 16
CELLS = T * T
COEFFS = [(1, 2), (2, 1), (2, 2), (1, 3), (3, 1)]
DEFAULT_DELTA = 26.0
LOW, HIGH = 16.0, 238.0  # active block mean range


def _dct_matrix() -> np.ndarray:
    c = np.zeros((B, B))
    for k in range(B):
        a = math.sqrt(1 / B) if k == 0 else math.sqrt(2 / B)
        for n in range(B):
            c[k, n] = a * math.cos(math.pi * (2 * n + 1) * k / (2 * B))
    return c


_C = _dct_matrix()
_CU = np.stack([_C[u] for u, _ in COEFFS])  # (K, 8)
_CV = np.stack([_C[v] for _, v in COEFFS])
# pixel-domain basis of each used coefficient: (K, 8, 8)
_BASIS = np.einsum("ki,kj->kij", _CU, _CV)


def _luma(rgb: np.ndarray) -> np.ndarray:
    return rgb[..., 0] * 0.299 + rgb[..., 1] * 0.587 + rgb[..., 2] * 0.114


class _Key:
    def __init__(self, key: bytes):
        perm = P.keyed_permutation(key, "img-cells", CELLS)
        self.cell_bit = np.array([perm[c] % P.PAYLOAD_BITS for c in range(CELLS)])
        masks = P.shake(key, "img-masks", CELLS)
        self.cell_mask = np.array([m & 1 for m in masks])
        d = P.shake(key, "img-dither", 2 * len(COEFFS))
        self.dither = np.array([int.from_bytes(d[2 * k : 2 * k + 2], "big") / 65536.0 for k in range(len(COEFFS))])
        # A[cell, bit] = +1/-1 maps cell evidence onto channel bits
        self.A = np.zeros((CELLS, P.PAYLOAD_BITS))
        self.A[np.arange(CELLS), self.cell_bit] = 1 - 2 * self.cell_mask
        ty, tx = np.divmod(np.arange(CELLS), T)
        phases = [(py, px) for py in range(T) for px in range(T)]
        # src[phase, original_cell] = received cell index
        self.phase_src = np.array([((ty - py) % T) * T + ((tx - px) % T) for py, px in phases])


def _blocks(y: np.ndarray, oy: int = 0, ox: int = 0) -> np.ndarray:
    h, w = y.shape
    nby, nbx = (h - oy) // B, (w - ox) // B
    v = y[oy : oy + nby * B, ox : ox + nbx * B]
    return v.reshape(nby, B, nbx, B).transpose(0, 2, 1, 3)


def _coeffs(blocks: np.ndarray) -> np.ndarray:
    return np.einsum("ki,abij,kj->abk", _CU, blocks, _CV)


def _qim(c: np.ndarray, bits: np.ndarray, delta: float, dither: np.ndarray) -> np.ndarray:
    off = dither * delta + bits[..., None] * (delta / 2)
    return np.round((c - off) / delta) * delta + off


def _soft(c: np.ndarray, delta: float, dither: np.ndarray) -> np.ndarray:
    """Per-coefficient evidence for bit 1 in [-1, 1]."""
    d0 = np.abs(c - _qim(c, np.zeros(c.shape[:-1]), delta, dither))
    d1 = np.abs(c - _qim(c, np.ones(c.shape[:-1]), delta, dither))
    return (d0 - d1) / (delta / 2)


@dataclass
class ImageExtraction:
    wm_id: bytes | None
    flips: int = 0
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"wm_id": self.wm_id.hex() if self.wm_id else None, "bits_corrected": self.flips, **self.details}


class ImageWatermarker:
    def __init__(self, key: bytes, delta: float = DEFAULT_DELTA):
        self.key = key
        self.k = _Key(key)
        self.delta = delta
        self._white = np.frombuffer(P.bits_to_bytes(P.whitening(key)), dtype=np.uint8)

    # ---------------------------------------------------------------- embed
    def embed_array(self, rgb: np.ndarray, wm_id: bytes, iterations: int = 4) -> np.ndarray:
        word = np.array(P.encode(wm_id, self.key))
        orig = rgb.astype(np.float64)
        work = orig.copy()
        blk0 = _blocks(_luma(orig))
        nby, nbx = blk0.shape[:2]
        active = (blk0.mean(axis=(2, 3)) >= LOW) & (blk0.mean(axis=(2, 3)) <= HIGH)
        by, bx = np.meshgrid(np.arange(nby), np.arange(nbx), indexing="ij")
        cell = (by % T) * T + (bx % T)
        bits = word[self.k.cell_bit[cell]] ^ self.k.cell_mask[cell]
        for _ in range(iterations):
            y = _luma(work)
            blk = _blocks(y)
            c = _coeffs(blk)
            target = _qim(c, bits, self.delta, self.k.dither)
            diff = np.where(active[..., None], target - c, 0.0)
            if np.abs(diff).max() < 0.25:
                break
            dpix = np.einsum("abk,kij->abij", diff, _BASIS)  # (nby, nbx, 8, 8)
            dy = np.zeros_like(y)
            dy[: nby * B, : nbx * B] = dpix.transpose(0, 2, 1, 3).reshape(nby * B, nbx * B)
            work = np.clip(work + dy[..., None], 0, 255)
        return np.clip(np.round(work), 0, 255).astype(np.uint8)

    def embed_bytes(self, data: bytes, wm_id: bytes) -> tuple[bytes, dict]:
        img = Image.open(io.BytesIO(data))
        fmt = (img.format or "PNG").upper()
        info = {k: img.info[k] for k in ("icc_profile", "exif", "dpi") if k in img.info}
        mode = img.mode
        alpha = None
        if mode in ("RGBA", "LA") or (mode == "P" and "transparency" in img.info):
            img = img.convert("RGBA")
            alpha = np.array(img)[..., 3]
            rgb = np.array(img)[..., :3]
        elif mode == "L":
            g = np.array(img)
            rgb = np.stack([g, g, g], axis=-1)
        else:
            rgb = np.array(img.convert("RGB"))
        marked = self.embed_array(rgb, wm_id)
        if mode == "L":
            out = Image.fromarray(np.round(_luma(marked.astype(np.float64))).clip(0, 255).astype(np.uint8), "L")
        elif alpha is not None:
            out = Image.fromarray(np.dstack([marked, alpha]), "RGBA")
        else:
            out = Image.fromarray(marked, "RGB")
        buf = io.BytesIO()
        save_fmt = fmt if fmt in ("PNG", "JPEG", "BMP", "TIFF", "WEBP") else "PNG"
        kwargs = dict(info)
        if save_fmt == "JPEG":
            kwargs.update(quality=95, subsampling=0)
            if out.mode == "RGBA":
                out = out.convert("RGB")
        if save_fmt == "WEBP":
            kwargs.update(lossless=True)
        out.save(buf, format=save_fmt, **kwargs)
        stats = {
            "format": save_fmt,
            "width": rgb.shape[1],
            "height": rgb.shape[0],
            "psnr_db": round(psnr(rgb, np.array(out.convert("RGB"))), 2),
        }
        return buf.getvalue(), stats

    # --------------------------------------------------------------- extract
    def _try_offsets(self, y: np.ndarray, deadline_hits: int = 1):
        offsets = [(0, 0)] + [(oy, ox) for oy in range(B) for ox in range(B) if (oy, ox) != (0, 0)]
        best_weak = None
        for oy, ox in offsets:
            blk = _blocks(y, oy, ox)
            if blk.shape[0] == 0 or blk.shape[1] == 0:
                continue
            nby, nbx = blk.shape[:2]
            m = blk.mean(axis=(2, 3))
            active = (m >= LOW - 4) & (m <= HIGH + 4)
            s = _soft(_coeffs(blk), self.delta, self.k.dither).sum(axis=-1) * active
            by, bx = np.meshgrid(np.arange(nby), np.arange(nbx), indexing="ij")
            S = np.zeros(CELLS)
            np.add.at(S, ((by % T) * T + (bx % T)).ravel(), s.ravel())
            soft_bits = S[self.k.phase_src] @ self.k.A  # (phases, 96)
            # fast path: exact CRC check of the hard decision for every phase
            rows = np.packbits(soft_bits > 0, axis=1) ^ self._white
            for ph in range(CELLS):
                raw = rows[ph].tobytes()
                if P.crc_ok(raw):
                    wm = raw[: P.ID_BYTES]
                    return wm, 0, {"offset": [oy, ox], "phase": divmod(ph, T), "active_blocks": int(active.sum()),
                                   "reliability": round(float(np.abs(soft_bits[ph]).mean() / max(1, active.sum()) * P.PAYLOAD_BITS), 4)}
            # keep the most coherent phases for soft decoding
            energy = np.abs(soft_bits).sum(axis=1)
            for ph in np.argsort(-energy)[:2]:
                score = float(energy[ph] / (np.abs(S).sum() + 1e-9))
                if best_weak is None or score > best_weak[0]:
                    best_weak = (score, soft_bits[ph], (oy, ox), int(ph), int(active.sum()))
        if best_weak is not None:
            score, sb, off, ph, nact = best_weak
            wm, flips = P.chase_decode([float(v) for v in sb], self.key, max_flips=14)
            if wm is not None:
                return wm, flips, {"offset": list(off), "phase": divmod(ph, T), "active_blocks": nact, "coherence": round(score, 4)}
        return None, 0, {}

    def extract_array(self, rgb: np.ndarray, size_hints: list[tuple[int, int]] | None = None) -> ImageExtraction:
        rgb = rgb.astype(np.float64)
        h, w = rgb.shape[:2]
        tried = []
        candidates = [("as-is", rgb)]
        for hw, hh in size_hints or []:
            if (hw, hh) != (w, h) and abs((hw / hh) - (w / h)) / (hw / hh) < 0.03:
                img = Image.fromarray(np.clip(rgb, 0, 255).astype(np.uint8)).resize((hw, hh), Image.LANCZOS)
                candidates.append((f"rescaled-to-{hw}x{hh}", np.array(img).astype(np.float64)))
        for name, arr in candidates:
            tried.append(name)
            wm, flips, det = self._try_offsets(_luma(arr))
            if wm is not None:
                return ImageExtraction(wm, flips, {"geometry": name, **det, "hypotheses": tried})
        return ImageExtraction(None, 0, {"hypotheses": tried})

    def extract_bytes(self, data: bytes, size_hints=None) -> ImageExtraction:
        img = Image.open(io.BytesIO(data)).convert("RGB")
        return self.extract_array(np.array(img), size_hints)


def psnr(a: np.ndarray, b: np.ndarray) -> float:
    mse = np.mean((a.astype(np.float64) - b.astype(np.float64)) ** 2)
    return float("inf") if mse == 0 else 10 * math.log10(255.0**2 / mse)
