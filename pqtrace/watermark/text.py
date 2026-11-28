"""Invisible multi-layer forensic watermark for Unicode text.

Three independent layers carry the same 96-bit channel word, so that a
sanitisation step that kills one layer leaves the others readable:

1. **Zero-width frames** - full copies of the payload encoded in base-4 with
   default-ignorable code points (ZWSP, ZWNJ, ZWJ, INVISIBLE TIMES) behind an
   INVISIBLE SEPARATOR delimiter. Placed only right after an ASCII space so
   they never sit inside a word (no effect on Indic/Arabic shaping, emoji
   sequences or line breaking).
2. **Keyed homoglyphs** - selected Latin letters are swapped for the
   Cyrillic code points that render with the same glyph (a->U+0430 ...).
   Which letters carry which bit is decided by a keyed hash of the local
   context (previous word, word, letter position), so the layer is
   *self-synchronising*: an excerpt, a reordered paragraph or a re-flowed
   copy still decodes. Survives copy-paste, NFKC normalisation and
   zero-width stripping.
3. **Line-end parity** (plain text only) - a single trailing space or none,
   keyed by the line's content.

Decoding is soft-decision: every observation is a weighted vote for one
channel bit and the word is recovered with Chase decoding against the CRC.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field

from . import payload as P

ZW_ALPHABET = ["​", "‌", "‍", "⁢"]  # 2 bits per symbol
ZW_DELIM = "⁣"
ZW_SYMBOL = {c: i for i, c in enumerate(ZW_ALPHABET)}
FRAME_LEN = 1 + P.PAYLOAD_BITS // 2
_ZW_ALL = set(ZW_ALPHABET) | {ZW_DELIM}

HOMOGLYPHS = {
    "a": "а", "c": "с", "e": "е", "o": "о", "p": "р",
    "x": "х", "y": "у", "s": "ѕ", "i": "і", "j": "ј",
    "A": "А", "B": "В", "C": "С", "E": "Е", "H": "Н",
    "I": "І", "J": "Ј", "K": "К", "M": "М", "O": "О",
    "P": "Р", "S": "Ѕ", "T": "Т", "X": "Х",
}
LATIN_OF = {v: k for k, v in HOMOGLYPHS.items()}
_TOKEN = re.compile(r"[^\W\d_]+")
_SENT_END = re.compile(r"[.!?](?=\s)|\n")
_ASCII_LETTERS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")

W_FRAME, W_HOMOGLYPH, W_LINE = 4.0, 1.0, 1.0


def _eligible(tok: str) -> bool:
    """Latin words of 3+ letters containing at least one letter that has no
    Cyrillic twin - so genuine Cyrillic words are never touched or misread."""
    return len(tok) >= 3 and all(c in _ASCII_LETTERS for c in tok) and any(c not in HOMOGLYPHS for c in tok)


@dataclass
class TextExtraction:
    wm_id: bytes | None
    flips: int = 0
    layers: dict = field(default_factory=dict)
    decoded_with: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"wm_id": self.wm_id.hex() if self.wm_id else None, "bits_corrected": self.flips,
                "decoded_with": self.decoded_with, "layers": self.layers}


def _frame(word: list[int]) -> str:
    return ZW_DELIM + "".join(ZW_ALPHABET[(word[i] << 1) | word[i + 1]] for i in range(0, len(word), 2))


def _parse_frames(text: str) -> tuple[list[list[int]], list[tuple[int, int]]]:
    """Find our frames. Returns (decoded words, spans of every frame char run)."""
    words, spans = [], []
    i, n = 0, len(text)
    while i < n:
        if text[i] == ZW_DELIM:
            j = i + 1
            while j < n and text[j] in ZW_SYMBOL:
                j += 1
            spans.append((i, j))
            if j - i == FRAME_LEN:
                bits = []
                for c in text[i + 1 : j]:
                    v = ZW_SYMBOL[c]
                    bits += [v >> 1, v & 1]
                words.append(bits)
            i = j
        else:
            i += 1
    return words, spans


class TextWatermarker:
    def __init__(self, key: bytes, layers=("zw", "homoglyph", "lineend"), zw_interval: int = 20, hg_rate: float = 0.2, hs_rate: float = 0.45):
        self.key = key
        self.layers = set(layers)
        self.zw_interval = max(2, zw_interval)
        self.hg_threshold = int(256 * hg_rate)
        self.hs_threshold = int(256 * hs_rate)

    # ---------------------------------------------------------------- views
    @staticmethod
    def _clean_view(text: str) -> tuple[str, list[int]]:
        """Remove our frame runs; return (clean text, clean index -> original index)."""
        _, spans = _parse_frames(text)
        drop = set()
        for a, b in spans:
            drop.update(range(a, b))
        keep = [i for i in range(len(text)) if i not in drop]
        return "".join(text[i] for i in keep), keep

    @staticmethod
    def _normalise(s: str) -> str:
        return "".join(LATIN_OF.get(c, c) for c in s)

    def _hg_sites(self, norm: str):
        """Yield (norm_index, bit_index, mask, family) for every keyed homoglyph site.

        Family "w" is keyed by (previous word, word, letter): it survives
        excerpts, reordering and re-flowing. Family "s" is keyed by the whole
        whitespace-normalised sentence (digits included) and the word's
        position in it: it gives distinct bits to boilerplate sentences that
        differ only in numbers. The two families never share a site.
        """
        bounds = [0]
        for m in _SENT_END.finditer(norm):
            bounds.append(m.end())
        bounds.append(len(norm) + 1)
        sent_keys: dict[int, str] = {}
        prev, prev_end = "", -1
        cur_sent, tok_in_sent = -1, 0
        for m in _TOKEN.finditer(norm):
            tok = m.group()
            if prev_end >= 0 and "\n" in norm[prev_end + 1 : m.start()]:
                prev = ""  # context resets at line/paragraph breaks (text <-> DOCX parity)
            si = bisect.bisect_right(bounds, m.start()) - 1
            if si != cur_sent:
                cur_sent, tok_in_sent = si, 0
                if si not in sent_keys:
                    seg = " ".join(norm[bounds[si] : bounds[si + 1]].split()).lower()
                    sent_keys[si] = P.shake(b"", "sent|" + seg, 8).hex()
            if _eligible(tok):
                low = tok.lower()
                for j, c in enumerate(tok):
                    if c in HOMOGLYPHS:
                        h = P.shake(self.key, f"hg|{prev}|{low}|{j}", 4)
                        if h[0] < self.hg_threshold:
                            yield m.start() + j, int.from_bytes(h[1:3], "big") % P.PAYLOAD_BITS, h[3] & 1, "w"
                            continue
                        h = P.shake(self.key, f"hs|{sent_keys[si]}|{tok_in_sent}|{j}", 4)
                        if h[0] < self.hs_threshold:
                            yield m.start() + j, int.from_bytes(h[1:3], "big") % P.PAYLOAD_BITS, h[3] & 1, "s"
            tok_in_sent += 1
            prev, prev_end = tok.lower(), m.end() - 1

    def _line_site(self, content: str) -> tuple[int, int] | None:
        ctx = self._normalise("".join(c for c in content if c not in _ZW_ALL)).strip()
        if not ctx:
            return None
        h = P.shake(self.key, "le|" + ctx, 3)
        return int.from_bytes(h[0:2], "big") % P.PAYLOAD_BITS, h[2] & 1

    # ---------------------------------------------------------------- embed
    def edits(self, text: str, wm_id: bytes, space_counter: int = 0) -> tuple[dict[int, str], int]:
        """Per-character replacements (original index -> new string) applying the
        zero-width and homoglyph layers. Used directly by the DOCX engine."""
        word = P.encode(wm_id, self.key)
        clean, idx = self._clean_view(text)
        out: dict[int, str] = {}
        # remove stale frames from earlier marking
        kept = set(idx)
        for i in range(len(text)):
            if i not in kept:
                out[i] = ""
        norm = self._normalise(clean)
        # revert any pre-existing homoglyphs inside eligible tokens, then re-mark
        if "homoglyph" in self.layers:
            for m in _TOKEN.finditer(norm):
                if _eligible(m.group()):
                    for j in range(m.start(), m.end()):
                        if clean[j] != norm[j]:
                            out[idx[j]] = norm[j]
            for ni, bit_idx, mask, _fam in self._hg_sites(norm):
                target = HOMOGLYPHS[norm[ni]] if word[bit_idx] ^ mask else norm[ni]
                if clean[ni] != target:
                    out[idx[ni]] = target
                else:
                    out.pop(idx[ni], None)
        if "zw" in self.layers:
            frame = _frame(word)
            for ci in range(len(clean) - 1):
                if clean[ci] == " " and not clean[ci + 1].isspace():
                    if space_counter % self.zw_interval == self.zw_interval // 2:
                        out[idx[ci]] = out.get(idx[ci], " ") + frame
                    space_counter += 1
        return out, space_counter

    @staticmethod
    def apply(text: str, edits: dict[int, str]) -> str:
        return "".join(edits.get(i, c) for i, c in enumerate(text))

    def embed(self, text: str, wm_id: bytes) -> tuple[str, dict]:
        edits, _ = self.edits(text, wm_id)
        marked = self.apply(text, edits)
        stats = {
            "zw_frames": marked.count(ZW_DELIM),
            "homoglyphs": sum(1 for c in marked if c in LATIN_OF),
            "line_marks": 0,
        }
        if "zw" in self.layers and stats["zw_frames"] == 0:
            marked += _frame(P.encode(wm_id, self.key))  # short text: one frame at the end
            stats["zw_frames"] = 1
        if "lineend" in self.layers:
            marked, stats["line_marks"] = self._embed_lines(marked, P.encode(wm_id, self.key))
        return marked, stats

    def _embed_lines(self, text: str, word: list[int]) -> tuple[str, int]:
        lines = text.split("\n")
        marks = 0
        for k, line in enumerate(lines):
            cr = line.endswith("\r")
            body = line[:-1] if cr else line
            stripped = body.rstrip(" ")
            trailing = body[len(stripped):]
            if trailing not in ("", " ") or (stripped and stripped[-1] in " \t"):
                continue  # markdown hard breaks / tabs are left untouched
            site = self._line_site(stripped)
            if site is None:
                continue
            bit_idx, mask = site
            bit = word[bit_idx] ^ mask
            lines[k] = stripped + (" " if bit else "") + ("\r" if cr else "")
            marks += 1
        return "\n".join(lines), marks

    # --------------------------------------------------------------- extract
    def votes(self, text: str) -> dict[str, list[tuple[int, int, float]]]:
        """Per-layer observations: layer -> [(bit_index, observed_bit, weight)]."""
        obs: dict[str, list[tuple[int, int, float]]] = {"zw": [], "homoglyph": [], "homoglyph_sentence": [], "lineend": []}
        frames, _ = _parse_frames(text)
        for w in frames:
            obs["zw"] += [(i, b, W_FRAME) for i, b in enumerate(w)]
        clean, _ = self._clean_view(text)
        norm = self._normalise(clean)
        for ni, bit_idx, mask, fam in self._hg_sites(norm):
            b = (1 if clean[ni] in LATIN_OF else 0) ^ mask
            obs["homoglyph" if fam == "w" else "homoglyph_sentence"].append((bit_idx, b, W_HOMOGLYPH))
        for line in text.split("\n"):
            body = line[:-1] if line.endswith("\r") else line
            stripped = body.rstrip(" ")
            trailing = body[len(stripped):]
            if trailing not in ("", " ") or (stripped and stripped[-1] in " \t"):
                continue
            site = self._line_site(stripped)
            if site is None:
                continue
            bit_idx, mask = site
            obs["lineend"].append((bit_idx, (1 if trailing == " " else 0) ^ mask, W_LINE))
        return obs

    @staticmethod
    def _soft(obs, layers) -> list[float]:
        soft = [0.0] * P.PAYLOAD_BITS
        for name in layers:
            for i, b, w in obs[name]:
                soft[i] += w if b else -w
        return soft

    # Decoding hypotheses: a layer whose context was destroyed (e.g. sentence
    # keys after re-wording) only adds noise, so subsets are tried too; the
    # CRC (and ultimately the ledger commitment) arbitrates.
    HYPOTHESES = (
        ("zw", "homoglyph", "homoglyph_sentence", "lineend"),
        ("zw", "homoglyph", "lineend"),
        ("zw", "homoglyph_sentence", "lineend"),
        ("homoglyph", "homoglyph_sentence"),
        ("homoglyph",),
        ("homoglyph_sentence",),
        ("lineend",),
    )

    def extract(self, text: str) -> TextExtraction:
        obs = self.votes(text)
        wm_id, flips, used = None, 0, None
        for hyp in self.HYPOTHESES:
            if not any(obs[l] for l in hyp):
                continue
            wm_id, flips = P.chase_decode(self._soft(obs, hyp), self.key, max_flips=16)
            if wm_id:
                used = hyp
                break
        layers = {}
        word = P.encode(wm_id, self.key) if wm_id else None
        for name, v in obs.items():
            info = {"observations": len(v)}
            if word and v:
                info["agreement"] = round(sum(1 for i, b, _ in v if word[i] == b) / len(v), 4)
                info["bits_covered"] = len({i for i, _, _ in v})
                info["decodes_alone"] = P.chase_decode(self._soft(obs, (name,)), self.key, max_flips=8)[0] == wm_id
            layers[name] = info
        layers["zw"]["frames"] = len(obs["zw"]) // P.PAYLOAD_BITS
        return TextExtraction(wm_id, flips, layers, list(used) if used else [])


def strip_invisible(text: str) -> str:
    """What a careful leaker would do: remove all zero-width / format chars."""
    return "".join(c for c in text if c not in _ZW_ALL and c not in "⁠﻿")


def to_skeleton(text: str) -> str:
    """Confusables normalisation attack: map homoglyphs back to Latin."""
    return "".join(LATIN_OF.get(c, c) for c in text)
