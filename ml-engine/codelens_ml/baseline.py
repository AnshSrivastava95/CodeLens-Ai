"""TF-IDF + Logistic Regression / Linear SVM vulnerability detectors.

Benign training rows are subsampled; validation and test keep their natural balance.
Scores are Platt-calibrated and thresholded on validation, so test data is used once.
"""
import argparse
from datetime import datetime, timezone

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC

from . import config, data, metrics
from .dedup import tokens


def train(codes, y, max_features=60000, min_df=5):
    vec = TfidfVectorizer(tokenizer=tokens, token_pattern=None, lowercase=False, ngram_range=(1, 2),
                          min_df=min_df, max_features=max_features, sublinear_tf=True, dtype=np.float32)
    x = vec.fit_transform(codes)
    models = {
        "tfidf_logreg": LogisticRegression(C=1.0, class_weight="balanced", max_iter=1000, random_state=config.SEED),
        "tfidf_linear_svm": LinearSVC(C=0.1, class_weight="balanced", random_state=config.SEED),
    }
    for m in models.values():
        m.fit(x, y)
    return vec, models


def calibrate(scores, y):
    return LogisticRegression(C=1e6).fit(np.asarray(scores).reshape(-1, 1), y)


def probability(bundle, codes):
    s = bundle["model"].decision_function(bundle["vectorizer"].transform(codes))
    return bundle["calibrator"].predict_proba(s.reshape(-1, 1))[:, 1]


def evaluate(bundles, out=None, with_plots=True):
    codes, y, cwes = data.load("test")
    pairs = data.load_paired()
    syn_path = config.SYNTHETIC / "synthetic_test.jsonl"
    syn = list(data.rows(syn_path)) if syn_path.exists() else []
    for name, b in bundles.items():
        p = probability(b, codes)
        r = metrics.binary(y, p, b["threshold"])
        r["per_cwe"] = metrics.per_cwe_recall(y, p, cwes, b["threshold"])
        if pairs:
            r["paired_test"] = metrics.paired(pairs, probability(b, [x["func"][:data.MAX_CHARS] for x in pairs]))
        report = {"dataset": "PrimeVul-v0.1", "trained_at": b["trained_at"], "train": b["train_info"],
                  "validation": b["validation"], "test": r}
        if syn:
            report["synthetic_test"] = metrics.binary([s["label"] for s in syn], probability(b, [s["code"] for s in syn]), b["threshold"])
            report["synthetic_note"] = "Synthetic results are reported separately and are not a real-world benchmark."
        metrics.save_report(name, report, out)
        if with_plots:
            metrics.plots(name, np.array(y), p, r, out=out)
        print(name, {k: r[k] for k in ("precision", "recall", "f1", "roc_auc", "pr_auc")}, r.get("paired_test"), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--evaluate-only", action="store_true")
    ap.add_argument("--benign-ratio", type=float, default=5)
    args = ap.parse_args()
    config.ensure_dirs()
    path = config.MODELS / "baseline.joblib"
    if args.evaluate_only:
        if not path.exists():
            raise SystemExit("No trained baseline. Run: python -m codelens_ml.baseline")
        return evaluate(joblib.load(path))
    codes, y, _ = data.load("train", args.benign_ratio)
    info = {"n": len(y), "positives": sum(y), "benign_per_vulnerable": args.benign_ratio}
    print("train", info, flush=True)
    vec, models = train(codes, y)
    del codes
    vc, vy, _ = data.load("validation")
    xv = vec.transform(vc)
    bundles = {}
    for name, m in models.items():
        s = m.decision_function(xv)
        cal = calibrate(s, vy)
        p = cal.predict_proba(s.reshape(-1, 1))[:, 1]
        t = metrics.best_threshold(vy, p)
        bundles[name] = {"vectorizer": vec, "model": m, "calibrator": cal, "threshold": t, "train_info": info,
                         "trained_at": datetime.now(timezone.utc).isoformat(), "validation": metrics.binary(vy, p, t)}
    joblib.dump(bundles, path)
    evaluate(bundles)


if __name__ == "__main__":
    main()
