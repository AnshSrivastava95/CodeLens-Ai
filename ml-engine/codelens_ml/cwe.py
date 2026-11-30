"""Multi-class CWE classifier for functions already known or suspected to be vulnerable.

Only single-CWE rows and classes with enough training support are modelled. Predictions
whose probability is below a validation-chosen threshold are withheld.
"""
import argparse
import json
from collections import Counter
from datetime import datetime, timezone

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score

from . import config, data
from .dedup import tokens

MIN_SUPPORT = 100
TARGET_PRECISION = 0.6


def load(split, classes=None):
    codes, ys = [], []
    for r in data.rows(config.PROCESSED / f"{split}.jsonl"):
        if r["label"] == 1 and r["cwe_id"] and (classes is None or r["cwe_id"] in classes):
            codes.append(r["code"][:data.MAX_CHARS])
            ys.append(r["cwe_id"])
    return codes, ys


def predict(bundle, codes):
    p = bundle["model"].predict_proba(bundle["vectorizer"].transform(codes))
    best = p.argmax(axis=1)
    return bundle["model"].classes_[best], p[np.arange(len(best)), best]


def evaluate(bundle):
    classes = set(bundle["model"].classes_)
    codes, y = load("test", classes)
    all_n = len(load("test")[1])
    pred, conf = predict(bundle, codes)
    y = np.array(y)
    shown = conf >= bundle["threshold"]
    report = {
        "model": "cwe_classifier", "dataset": "PrimeVul-v0.1", "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "trained_at": bundle["trained_at"], "min_train_support": MIN_SUPPORT, "classes": sorted(classes),
        "n_test": len(y), "n_test_excluded_unsupported_cwe": all_n - len(y),
        "accuracy": float((pred == y).mean()),
        "macro_f1": float(f1_score(y, pred, average="macro", labels=sorted(classes), zero_division=0)),
        "majority_class_accuracy": Counter(y.tolist()).most_common(1)[0][1] / len(y),
        "abstention": {"threshold": bundle["threshold"], "coverage": float(shown.mean()),
                       "accuracy_when_shown": float((pred[shown] == y[shown]).mean()) if shown.any() else None},
        "per_class": {k: v for k, v in classification_report(y, pred, output_dict=True, zero_division=0).items() if k.startswith("CWE")},
    }
    (config.REPORTS / "cwe_classifier_metrics.json").write_text(json.dumps(report, indent=2))
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    items = sorted(report["per_class"].items(), key=lambda kv: kv[1]["f1-score"])
    fig, ax = plt.subplots(figsize=(6, 5))
    ax.barh([f"{k} (n={int(v['support'])})" for k, v in items], [v["f1-score"] for _, v in items])
    ax.set(xlabel="F1", title="CWE classifier: per-class F1")
    fig.tight_layout()
    fig.savefig(config.REPORTS / "cwe_classifier_per_class.png", dpi=110)
    print({k: report[k] for k in ("n_test", "accuracy", "macro_f1", "majority_class_accuracy", "abstention")})


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--evaluate-only", action="store_true")
    args = ap.parse_args()
    config.ensure_dirs()
    path = config.MODELS / "cwe.joblib"
    if args.evaluate_only:
        if not path.exists():
            raise SystemExit("No trained CWE classifier. Run: python -m codelens_ml.cwe")
        return evaluate(joblib.load(path))
    codes, y = load("train")
    classes = {c for c, n in Counter(y).items() if n >= MIN_SUPPORT}
    sel = [i for i, c in enumerate(y) if c in classes]
    codes, y = [codes[i] for i in sel], [y[i] for i in sel]
    vec = TfidfVectorizer(tokenizer=tokens, token_pattern=None, lowercase=False, ngram_range=(1, 2), min_df=3,
                          max_features=40000, sublinear_tf=True, dtype=np.float32)
    model = LogisticRegression(C=5, class_weight="balanced", max_iter=1000).fit(vec.fit_transform(codes), y)
    bundle = {"vectorizer": vec, "model": model, "threshold": 1.01, "trained_at": datetime.now(timezone.utc).isoformat()}
    vc, vy = load("validation", classes)
    pred, conf = predict(bundle, vc)
    ok = pred == np.array(vy)
    for t in np.arange(0.2, 0.96, 0.05):  # lowest threshold reaching the target precision
        m = conf >= t
        if m.sum() >= 20 and ok[m].mean() >= TARGET_PRECISION:
            bundle["threshold"] = float(t)
            break
    joblib.dump(bundle, path)
    evaluate(bundle)


if __name__ == "__main__":
    main()
