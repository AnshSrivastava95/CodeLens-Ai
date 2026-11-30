"""Inference facade. Missing models are reported as unavailable; nothing is ever guessed."""
import json
import queue
import subprocess
import sys
import threading
from pathlib import Path

import numpy as np

from . import config
from .dedup import TOKEN

BASELINE_NAME = "tfidf_logreg"


def torch_python():
    p = Path(config.setting("CODELENS_TORCH_PYTHON") or config.HOME / "venv-torch" / "Scripts" / "python.exe")
    return p if p.exists() else None


class TransformerWorker:
    """Keeps CodeBERT in its own process so PyTorch stays optional and crashes stay contained."""

    def __init__(self):
        self.proc, self.out, self.lock = None, None, threading.Lock()

    def available(self):
        return bool(torch_python()) and (config.MODELS / "transformer" / "codelens.json").exists()

    def _start(self):
        self.proc = subprocess.Popen([str(torch_python()), "-m", "codelens_ml.transformer", "worker"], cwd=config.ML_ROOT,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
        self.out = queue.Queue()

        def pump(stream, q):
            for line in stream:
                q.put(line)
            q.put("")
        threading.Thread(target=pump, args=(self.proc.stdout, self.out), daemon=True).start()
        self._read(120)

    def _read(self, timeout):
        line = self.out.get(timeout=timeout)
        if not line:
            raise RuntimeError("transformer worker exited")
        return json.loads(line)

    def predict(self, codes, timeout=90):
        with self.lock:
            try:
                if self.proc is None or self.proc.poll() is not None:
                    self._start()
                self.proc.stdin.write(json.dumps({"codes": codes}) + "\n")
                self.proc.stdin.flush()
                r = self._read(timeout)
                if "error" in r:
                    raise RuntimeError(r["error"])
                return r
            except Exception:
                self.close()
                raise

    def close(self):
        if self.proc:
            self.proc.kill()
            self.proc = None


class Predictor:
    def __init__(self, models=None):
        self.dir = models or config.MODELS
        self._cache = {}
        self.worker = TransformerWorker()

    def _bundle(self, name):
        path = self.dir / f"{name}.joblib"
        if not path.exists():
            return None
        key = path.stat().st_mtime_ns
        if self._cache.get(name, (None,))[0] != key:
            import joblib
            self._cache[name] = (key, joblib.load(path))
        return self._cache[name][1]

    def status(self):
        return {"baseline": (self.dir / "baseline.joblib").exists(), "cwe_classifier": (self.dir / "cwe.joblib").exists(),
                "transformer": self.worker.available(), "python": sys.version.split()[0]}

    def explain(self, bundle, code, k=8):
        """Top positive linear contributions (tf-idf x coefficient), with the lines holding each feature."""
        row = bundle["vectorizer"].transform([code]).tocoo()
        contrib = row.data * bundle["model"].coef_[0][row.col]
        names = bundle["vectorizer"].get_feature_names_out()
        wanted = {str(names[row.col[i]]): float(contrib[i]) for i in np.argsort(contrib)[::-1][:k] if contrib[i] > 0}
        toks, lines, line, last = [], {}, 1, 0
        for m in TOKEN.finditer(code):
            line += code.count("\n", last, m.start())
            last = m.start()
            if not m.group().startswith(("//", "/*")):
                toks.append((m.group(), line))
        for i, (t, ln) in enumerate(toks):
            for feature in (t, f"{t} {toks[i + 1][0]}" if i + 1 < len(toks) else None):
                if feature in wanted:
                    lines.setdefault(feature, set()).add(ln)
        return [{"feature": f, "contribution": c, "lines": sorted(lines.get(f, ()))[:20]} for f, c in wanted.items()]

    def predict(self, codes, use_transformer=False):
        """Returns ([per-function dict], warnings), or (None, warnings) without a trained model."""
        warnings = []
        bundles = self._bundle("baseline")
        if not bundles:
            return None, ["ML model unavailable: not trained yet. Only static analysis ran."]
        from .baseline import probability
        b = bundles[BASELINE_NAME]
        results = []
        for code, p in zip(codes, probability(b, codes)):
            results.append({"model": BASELINE_NAME, "probability": float(p), "threshold": b["threshold"],
                            "flagged": bool(p >= b["threshold"]), "explanation": [], "cwe": None})
        if use_transformer:
            if self.worker.available():
                try:
                    r = self.worker.predict(codes)
                    for res, p in zip(results, r["probabilities"]):
                        res.update(model="codebert", probability=p, threshold=r["threshold"], flagged=p >= r["threshold"])
                except Exception as e:
                    warnings.append(f"CodeBERT failed ({type(e).__name__}); the TF-IDF baseline was used.")
            else:
                warnings.append("CodeBERT is not trained or installed; the TF-IDF baseline was used.")
        cwe = self._bundle("cwe")
        for code, res in zip(codes, results):
            if res["flagged"]:
                res["explanation"] = self.explain(b, code)
                res["explanation_model"] = BASELINE_NAME
                if cwe:
                    from .cwe import predict
                    c, conf = predict(cwe, [code])
                    if conf[0] >= cwe["threshold"]:
                        res["cwe"] = {"id": str(c[0]), "probability": float(conf[0])}
        return results, warnings
