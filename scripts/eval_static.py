"""Static rules on the synthetic test set. Synthetic only: not a real-world benchmark."""
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "ml-engine"), str(ROOT / "security-engine")]
from codelens_ml import config, synthetic  # noqa: E402
from codelens_security import rules  # noqa: E402

out = defaultdict(lambda: [0, 0, 0, 0])  # tp, fn, fp, tn
for split in ("train", "test"):
    for r in synthetic.generate(split):
        hit = bool(rules.analyze(r["code"], "c")[0])
        out[f"{split} {r['metadata']['paired_cwe']}"][(0 if hit else 1) if r["label"] else (2 if hit else 3)] += 1
res = {k: dict(zip(("tp", "fn", "fp", "tn"), v)) for k, v in out.items()}
config.ensure_dirs()
(config.REPORTS / "static_synthetic_metrics.json").write_text(
    json.dumps({"synthetic": True, "note": "Any rule firing counts as a detection.", "results": res}, indent=2))
for k, v in res.items():
    print(k, v)
