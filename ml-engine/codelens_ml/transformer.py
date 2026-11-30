"""Optional CodeBERT fine-tuning, evaluation and inference worker (separate venv; CPU or GPU).

  python -m codelens_ml.transformer train      memory-efficient fine-tuning
  python -m codelens_ml.transformer evaluate
  python -m codelens_ml.transformer worker     JSON lines on stdin -> JSON lines on stdout
"""
import argparse
import contextlib
import json
import os
import random
import sys
import time
from datetime import datetime, timezone

import numpy as np

from . import config, data, metrics

OUT = config.MODELS / "transformer"


def softmax1(logits):
    e = np.exp(logits - logits.max(axis=1, keepdims=True))
    return e[:, 1] / e.sum(axis=1)


class Runner:
    def __init__(self, source, train=False, frozen=6, cpu=False):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        self.torch = torch
        self.device = "cuda" if torch.cuda.is_available() and not cpu else "cpu"
        self.tok = AutoTokenizer.from_pretrained(source)
        self.model = AutoModelForSequenceClassification.from_pretrained(source, num_labels=2).to(self.device)
        if train:
            base = self.model.base_model
            for p in base.embeddings.parameters():
                p.requires_grad = False
            for layer in base.encoder.layer[:frozen]:
                for p in layer.parameters():
                    p.requires_grad = False

    def amp(self):
        return self.torch.autocast("cuda", dtype=self.torch.float16) if self.device == "cuda" else contextlib.nullcontext()

    def batch(self, codes, max_len):
        enc = self.tok(codes, truncation=True, max_length=max_len, padding=True, return_tensors="pt")
        return {k: v.to(self.device) for k, v in enc.items()}

    def logits(self, codes, max_len, bs=16, progress=False):
        self.model.eval()
        order = sorted(range(len(codes)), key=lambda i: len(codes[i]))
        out = np.zeros((len(codes), 2), np.float32)
        with self.torch.no_grad():
            for n, s in enumerate(range(0, len(order), bs)):
                ids = order[s:s + bs]
                with self.amp():
                    lg = self.model(**self.batch([codes[i][:6000] for i in ids], max_len)).logits
                out[ids] = lg.float().cpu().numpy()
                if progress and n % 300 == 0:
                    print(f"  inference {s}/{len(order)}", flush=True)
        return out


def loss_of(logits, y, weight):
    lp = logits - np.log(np.exp(logits).sum(axis=1, keepdims=True))
    y = np.array(y)
    w = np.where(y == 1, weight, 1.0)
    return float(-(lp[np.arange(len(y)), y] * w).sum() / w.sum())


def train(a):
    import torch
    random.seed(config.SEED)
    np.random.seed(config.SEED)
    torch.manual_seed(config.SEED)
    codes, y, _ = data.load("train", a.benign_ratio)
    if a.max_train:
        sel = random.sample(range(len(y)), min(a.max_train, len(y)))
        codes, y = [codes[i] for i in sel], [y[i] for i in sel]
    codes = [c[:6000] for c in codes]
    vc, vy, _ = data.load("validation")
    r = Runner(a.base, train=True, frozen=a.freeze_layers, cpu=a.cpu)
    print(f"device={r.device} train={len(y)} positives={sum(y)} validation={len(vy)}", flush=True)
    weight = (len(y) - sum(y)) / max(sum(y), 1)
    lossf = torch.nn.CrossEntropyLoss(weight=torch.tensor([1.0, weight], device=r.device))
    opt = torch.optim.AdamW([p for p in r.model.parameters() if p.requires_grad], lr=a.lr, weight_decay=0.01)
    per_epoch = -(-len(y) // (a.batch_size * a.accumulate))
    total = per_epoch * a.epochs
    sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min((s + 1) / max(1, total // 10), max(0.0, (total - s) / total)))
    scaler = torch.amp.GradScaler("cuda", enabled=r.device == "cuda")
    history, best = [], -1.0
    for ep in range(1, a.epochs + 1):
        r.model.train()
        idx = list(range(len(y)))
        random.shuffle(idx)
        t0, run, nb = time.time(), 0.0, 0
        starts = range(0, len(idx), a.batch_size)
        for k, s in enumerate(starts):
            b = idx[s:s + a.batch_size]
            with r.amp():
                out = r.model(**r.batch([codes[i] for i in b], a.max_length)).logits
                loss = lossf(out.float(), torch.tensor([y[i] for i in b], device=r.device))
            scaler.scale(loss / a.accumulate).backward()
            run, nb = run + loss.item(), nb + 1
            if (k + 1) % a.accumulate == 0 or k + 1 == len(starts):
                scaler.unscale_(opt)
                torch.nn.utils.clip_grad_norm_(r.model.parameters(), 1.0)
                scaler.step(opt)
                scaler.update()
                opt.zero_grad(set_to_none=True)
                sched.step()
            if k % 200 == 0:
                print(f"epoch {ep} step {k}/{len(starts)} loss {run / nb:.4f} {time.time() - t0:.0f}s", flush=True)
        lg = r.logits(vc, a.max_length, progress=True)
        score = lg[:, 1] - lg[:, 0]
        m = metrics.binary(vy, softmax1(lg), 0.5)
        history.append({"epoch": ep, "train_loss": run / nb, "val_loss": loss_of(lg, vy, weight), "val_pr_auc": m["pr_auc"]})
        print("EPOCH", history[-1], flush=True)
        if m["pr_auc"] > best:
            best = m["pr_auc"]
            from sklearn.linear_model import LogisticRegression
            cal = LogisticRegression(C=1e6).fit(score.reshape(-1, 1), vy)
            p = cal.predict_proba(score.reshape(-1, 1))[:, 1]
            t = metrics.best_threshold(vy, p)
            OUT.mkdir(parents=True, exist_ok=True)
            r.model.save_pretrained(OUT)
            r.tok.save_pretrained(OUT)
            meta = {"base": a.base, "max_length": a.max_length, "cal_a": float(cal.coef_[0][0]), "cal_b": float(cal.intercept_[0]),
                    "threshold": t, "validation": metrics.binary(vy, p, t), "trained_at": datetime.now(timezone.utc).isoformat(),
                    "train_info": {"n": len(y), "positives": sum(y), "args": vars(a), "device": r.device}}
            (OUT / "codelens.json").write_text(json.dumps(meta, indent=2))
    (OUT / "history.json").write_text(json.dumps(history, indent=2))
    evaluate(a)


def load_meta():
    if not (OUT / "codelens.json").exists():
        raise SystemExit("No fine-tuned transformer. Run: python -m codelens_ml.transformer train")
    return json.loads((OUT / "codelens.json").read_text())


def calibrated(lg, meta):
    return 1 / (1 + np.exp(-(meta["cal_a"] * (lg[:, 1] - lg[:, 0]) + meta["cal_b"])))


def evaluate(a):
    meta = load_meta()
    hist = json.loads((OUT / "history.json").read_text()) if (OUT / "history.json").exists() else None
    r = Runner(OUT, cpu=a.cpu)
    codes, y, cwes = data.load("test")
    p = calibrated(r.logits(codes, meta["max_length"], progress=True), meta)
    res = metrics.binary(y, p, meta["threshold"])
    res["per_cwe"] = metrics.per_cwe_recall(y, p, cwes, meta["threshold"])
    pairs = data.load_paired()
    if pairs:
        res["paired_test"] = metrics.paired(pairs, calibrated(r.logits([x["func"] for x in pairs], meta["max_length"]), meta))
    report = {"dataset": "PrimeVul-v0.1", "trained_at": meta["trained_at"], "train": meta["train_info"],
              "validation": meta["validation"], "history": hist, "test": res}
    syn = config.SYNTHETIC / "synthetic_test.jsonl"
    if syn.exists():
        rows = list(data.rows(syn))
        report["synthetic_test"] = metrics.binary([x["label"] for x in rows],
                                                  calibrated(r.logits([x["code"] for x in rows], meta["max_length"]), meta), meta["threshold"])
        report["synthetic_note"] = "Synthetic results are reported separately and are not a real-world benchmark."
    metrics.save_report("codebert", report)
    metrics.plots("codebert", np.array(y), p, res, hist)
    print("TEST", {k: res[k] for k in ("precision", "recall", "f1", "roc_auc", "pr_auc")}, res.get("paired_test"), flush=True)


def worker(a):
    real = sys.stdout
    sys.stdout = sys.stderr  # keep library output off the protocol stream
    meta = load_meta()
    r = Runner(OUT, cpu=True)
    print(json.dumps({"ready": True}), file=real, flush=True)
    for line in sys.stdin:
        try:
            lg = r.logits(json.loads(line)["codes"], meta["max_length"])
            msg = {"probabilities": calibrated(lg, meta).tolist(), "threshold": meta["threshold"]}
        except Exception as e:  # report to parent; the service must survive
            msg = {"error": type(e).__name__}
        print(json.dumps(msg), file=real, flush=True)


def main():
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["train", "evaluate", "worker"])
    ap.add_argument("--base", default="microsoft/codebert-base")
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--accumulate", type=int, default=2)
    ap.add_argument("--max-length", type=int, default=256)
    ap.add_argument("--freeze-layers", type=int, default=6)
    ap.add_argument("--benign-ratio", type=float, default=2)
    ap.add_argument("--max-train", type=int, default=0)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--cpu", action="store_true")
    a = ap.parse_args()
    config.ensure_dirs()
    {"train": train, "evaluate": evaluate, "worker": worker}[a.command](a)


if __name__ == "__main__":
    main()
