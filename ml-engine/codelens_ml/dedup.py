"""Exact and near-duplicate fingerprints for C/C++ functions."""
import hashlib
import re
import zlib
from collections import defaultdict

import numpy as np

TOKEN = re.compile(
    r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|[A-Za-z_]\w*|\d[\w.]*|[^\s\w]""", re.S)
PERMS, BANDS, SHINGLE = 32, 8, 5
_rng = np.random.default_rng(42)
_A = _rng.integers(1, 2**31, PERMS, dtype=np.uint64) | np.uint64(1)
_B = _rng.integers(0, 2**31, PERMS, dtype=np.uint64)
_MASK = np.uint64(0xFFFFFFFF)


def tokens(code):
    return [t for t in TOKEN.findall(code) if not t.startswith(("//", "/*"))]


def exact_hash(toks):
    """Equal for functions that differ only in whitespace and comments."""
    return hashlib.sha1("\x00".join(toks).encode("utf-8", "replace")).digest()


def minhash(toks):
    n = max(1, len(toks) - SHINGLE + 1)
    grams = {zlib.crc32(" ".join(toks[i:i + SHINGLE]).encode("utf-8", "replace")) for i in range(n)}
    sh = np.fromiter(grams, dtype=np.uint64)
    if sh.size > 4000:
        sh = np.sort(sh)[:4000]
    return ((sh[:, None] * _A + _B) & _MASK).min(axis=0).astype(np.uint32)


def cross_split_near_duplicates(sigs, order, threshold=0.85):
    """Row positions to drop because they resemble an item of a higher-priority split.

    order: 0 test, 1 validation, 2 train. Estimated Jaccard is the fraction of equal
    MinHash components; LSH banding limits comparisons, so detection is approximate.
    """
    drop = set()
    width = PERMS // BANDS
    for b in range(BANDS):
        buckets = defaultdict(list)
        for i, k in enumerate(sigs[:, b * width:(b + 1) * width]):
            buckets[k.tobytes()].append(i)
        for ids in buckets.values():
            if len(ids) < 2:
                continue
            arr = np.array(ids)
            o = order[arr]
            for level in (1, 2):
                high, low = arr[o < level], arr[o == level]
                if not len(high):
                    continue
                for i in low:
                    if int(i) not in drop and ((sigs[high] == sigs[i]).mean(axis=1) >= threshold).any():
                        drop.add(int(i))
    return drop
