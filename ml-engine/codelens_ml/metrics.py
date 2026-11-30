"""Shared evaluation and plots for binary detectors."""
import json
from datetime import datetime, timezone

import numpy as np
from sklearn import metrics as M

from . import config


def best_threshold(y, p):
    """Threshold maximizing F1. Call on validation data only."""
    prec, rec, thr = M.precision_recall_curve(y, p)
    f1 = 2 * prec * rec / np.maximum(prec + rec, 1e-12)
    return float(thr[int(np.argmax(f1[:-1]))])


def binary(y, p, threshold):
    y, p = np.asarray(y), np.asarray(p)
    pred = (p >= threshold).astype(int)
    tn, fp, fn, tp = (int(v) for v in M.confusion_matrix(y, pred, labels=[0, 1]).ravel())
    both = len(set(y.tolist())) == 2
    return {
        "n": len(y), "positives": int(y.sum()), "threshold": float(threshold),
        "accuracy": float((tp + tn) / len(y)),
        "precision": float(M.precision_score(y, pred, zero_division=0)),
        "recall": float(M.recall_score(y, pred, zero_division=0)),
        "f1": float(M.f1_score(y, pred, zero_division=0)),
        "macro_f1": float(M.f1_score(y, pred, average="macro", zero_division=0)),
        "roc_auc": float(M.roc_auc_score(y, p)) if both else None,
        "pr_auc": float(M.average_precision_score(y, p)) if both else None,
        "pr_auc_random": float(y.mean()),
        "false_positive_rate": fp / max(fp + tn, 1), "false_negative_rate": fn / max(fn + tp, 1),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "always_negative_accuracy": float((y == 0).mean()),
    }


def per_cwe_recall(y, p, cwes, threshold, min_n=10):
    """Detection recall for vulnerable test functions, by CWE (a function may have several)."""
    groups = {}
    for yi, pi, ids in zip(y, p, cwes):
        if yi:
            for c in ids:
                groups.setdefault(c, []).append(pi >= threshold)
    return {c: {"n": len(v), "recall": float(np.mean(v))}
            for c, v in sorted(groups.items(), key=lambda kv: -len(kv[1])) if len(v) >= min_n}


def paired(rows, scores):
    """How often the vulnerable function outranks its own patched version (0.5 = chance)."""
    wins, n = 0.0, 0
    for i in range(0, len(rows) - 1, 2):
        a, b = rows[i], rows[i + 1]
        if {a["target"], b["target"]} == {0, 1} and a["commit_id"] == b["commit_id"]:
            v, s = (scores[i], scores[i + 1]) if a["target"] else (scores[i + 1], scores[i])
            wins += 1.0 if v > s else 0.5 if v == s else 0.0
            n += 1
    return {"pairs": n, "ranking_accuracy": wins / n if n else None, "chance": 0.5}


def plots(name, y, p, result, history=None, out=None):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    out = out or config.REPORTS
    cm = result["confusion_matrix"]

    def save(suffix, draw):
        fig, ax = plt.subplots(figsize=(5.5, 4.2))
        draw(ax)
        ax.set_title(f"{name}: {suffix.replace('_', ' ')}")
        fig.tight_layout()
        fig.savefig(out / f"{name}_{suffix}.png", dpi=110)
        plt.close(fig)

    def d_cm(ax):
        m = np.array([[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]])
        ax.imshow(m / np.maximum(m.sum(axis=1, keepdims=True), 1), cmap="Blues", vmin=0, vmax=1)
        for i in range(2):
            for j in range(2):
                ax.text(j, i, m[i, j], ha="center", va="center")
        ax.set(xticks=[0, 1], yticks=[0, 1], xticklabels=["safe", "vulnerable"], yticklabels=["safe", "vulnerable"],
               xlabel="predicted", ylabel="actual")

    def d_pr(ax):
        a, b, _ = M.precision_recall_curve(y, p)
        ax.plot(b, a)
        ax.axhline(result["pr_auc_random"], ls="--", c="gray")
        ax.set(xlabel="recall", ylabel="precision")

    def d_roc(ax):
        a, b, _ = M.roc_curve(y, p)
        ax.plot(a, b)
        ax.plot([0, 1], [0, 1], "--", c="gray")
        ax.set(xlabel="false positive rate", ylabel="true positive rate")

    def d_class(ax):
        ax.bar(["safe", "vulnerable"], [len(y) - int(np.sum(y)), int(np.sum(y))])
        ax.set_ylabel("test functions")

    save("confusion_matrix", d_cm)
    save("precision_recall", d_pr)
    save("roc", d_roc)
    save("class_distribution", d_class)
    if result.get("per_cwe"):
        top = list(result["per_cwe"].items())[:15][::-1]
        save("per_cwe_recall", lambda ax: (ax.barh([f"{c} (n={v['n']})" for c, v in top], [v["recall"] for _, v in top]),
                                           ax.set_xlabel("recall")))
    if history:
        def d_loss(ax):
            e = [h["epoch"] for h in history]
            ax.plot(e, [h["train_loss"] for h in history], marker="o", label="train")
            ax.plot(e, [h["val_loss"] for h in history], marker="o", label="validation")
            ax.set(xlabel="epoch", ylabel="loss")
            ax.legend()
        save("loss", d_loss)


def save_report(name, payload, out=None):
    out = out or config.REPORTS
    payload = {"model": name, "evaluated_at": datetime.now(timezone.utc).isoformat(), **payload}
    (out / f"{name}_metrics.json").write_text(json.dumps(payload, indent=2))
    return payload
