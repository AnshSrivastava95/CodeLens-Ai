"""Streaming access to the processed splits."""
import json
import random

from . import config

MAX_CHARS = 20000


def rows(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def load(split, benign_per_vulnerable=None, seed=config.SEED, root=None):
    """(codes, labels, cwe lists). Optionally subsample benign rows; only use that for training."""
    path = (root or config.PROCESSED) / f"{split}.jsonl"
    if not path.exists():
        raise SystemExit(f"{path} missing. Run codelens_ml.download then codelens_ml.preprocess")
    keep = None
    if benign_per_vulnerable is not None:
        labels = [r["label"] for r in rows(path)]
        benign = [i for i, y in enumerate(labels) if y == 0]
        n = min(len(benign), int(sum(labels) * benign_per_vulnerable))
        keep = set(random.Random(seed).sample(benign, n)) | {i for i, y in enumerate(labels) if y}
    codes, ys, cwes = [], [], []
    for i, r in enumerate(rows(path)):
        if keep is None or i in keep:
            codes.append(r["code"][:MAX_CHARS])
            ys.append(r["label"])
            cwes.append(r["cwe_ids"])
    return codes, ys, cwes


def load_paired():
    path = config.RAW / "primevul_test_paired.jsonl"
    return list(rows(path)) if path.exists() else []
