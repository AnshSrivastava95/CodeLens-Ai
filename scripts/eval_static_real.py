"""Built-in tree-sitter rules on the real PrimeVul test split (function-level: any rule firing)."""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "ml-engine"), str(ROOT / "security-engine")]
from codelens_ml import config, data  # noqa: E402
from codelens_security import rules  # noqa: E402

cm, by_rule, errors, cwe_match = Counter(), {}, 0, 0
for r in data.rows(config.PROCESSED / "test.jsonl"):
    try:
        found, _ = rules.analyze(r["code"][:data.MAX_CHARS], "cpp")
    except Exception:
        errors += 1
        continue
    cm[(r["label"], bool(found))] += 1
    cwe_match += r["label"] and any(f["cwe_id"] in r["cwe_ids"] for f in found)
    for rule in {f["rule_id"] for f in found}:
        by_rule.setdefault(rule, [0, 0])[r["label"]] += 1
tp, fp, fn, tn = cm[(1, True)], cm[(0, True)], cm[(1, False)], cm[(0, False)]
out = {"dataset": "PrimeVul-v0.1 test", "tn": tn, "fp": fp, "fn": fn, "tp": tp, "errors": errors,
       "precision": tp / max(tp + fp, 1), "recall": tp / max(tp + fn, 1), "false_positive_rate": fp / max(fp + tn, 1),
       "recall_with_matching_cwe": cwe_match / max(tp + fn, 1),
       "rules": {k: {"safe_functions": v[0], "vulnerable_functions": v[1]} for k, v in by_rule.items()}}
(config.REPORTS / "static_real_evaluation.json").write_text(json.dumps(out, indent=2))
print(json.dumps(out, indent=1))
