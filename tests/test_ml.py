import json

import numpy as np
import pytest

from codelens_ml import baseline, data, metrics, preprocess, synthetic
from codelens_ml.dedup import cross_split_near_duplicates, exact_hash, minhash, tokens
from codelens_ml.inference import Predictor


def row(i, code, target=0, commit=None, cwe=()):
    return {"idx": i, "func": code, "target": target, "project": "p", "commit_id": commit or f"c{i}", "cwe": list(cwe), "cve": "None"}


def body(seed):
    return "int f%d(int a) {\n" % seed + "".join(f"  x{seed}_{k} = g{seed}_{k}(a, {k});\n" for k in range(30)) + "}"


@pytest.fixture
def processed(tmp_path):
    splits = {
        "test": [row(1, body(1), 1, cwe=["CWE-787"]), row(2, body(2))],
        "validation": [row(3, body(3)), row(4, body(2) + " // same as test")],
        "train": [row(5, body(5), 1), row(6, body(6), commit="c1"), row(7, body(1).replace("29)", "77)"), 1),
                  row(8, body(8)), row(9, "   "), row(10, body(10), 0), row(11, body(10), 1)],
    }
    for k, v in splits.items():
        (tmp_path / f"raw_{k}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in v))
    src = [(k, tmp_path / f"raw_{k}.jsonl") for k in splits]
    return (*preprocess.run(src, tmp_path / "out", tmp_path / "sum"), tmp_path)


def test_exact_hash_ignores_comments_and_whitespace():
    assert exact_hash(tokens("int a; // x")) == exact_hash(tokens("int   a;/* y */"))
    assert exact_hash(tokens("int a;")) != exact_hash(tokens("int b;"))


def test_near_duplicate_dropped_from_lower_priority_only():
    a, b = body(1), body(1).replace("29)", "77)")
    sigs = np.stack([minhash(tokens(c)) for c in (a, b, body(9))])
    assert cross_split_near_duplicates(sigs, np.array([0, 2, 2])) == {1}
    assert cross_split_near_duplicates(sigs, np.array([2, 2, 2])) == set()


def test_preprocessing_removes_each_leak_type(processed):
    summary, report, tmp = processed
    s = report["splits"]
    assert s["validation"]["exact_duplicates"] == 1
    assert s["train"]["commit_overlap"] == 1
    assert s["train"]["near_duplicates"] == 1
    assert s["train"]["invalid"] == 1
    assert s["train"]["conflicting_label_duplicates"] == 2
    ids = {r["sample_id"] for r in data.rows(tmp / "out" / "train.jsonl")}
    assert ids == {"primevul-5", "primevul-8"}


def test_split_integrity_and_missing_cwe(processed):
    summary, _, tmp = processed
    assert not any(preprocess.verify(tmp / "out").values())
    assert summary["train"]["vulnerable_without_cwe"] == 1
    r = next(data.rows(tmp / "out" / "test.jsonl"))
    assert r["cve_id"] is None and r["synthetic"] is False and r["cwe_id"] == "CWE-787"


def test_verify_detects_planted_leak(processed):
    tmp = processed[2] / "out"
    first = (tmp / "test.jsonl").read_text().splitlines()[0]
    with open(tmp / "train.jsonl", "a") as f:
        f.write(first + "\n")
    assert preprocess.verify(tmp)["train/test exact"] == 1


def test_load_subsamples_reproducibly(processed):
    root = processed[2] / "out"
    assert data.load("train", 1, root=root) == data.load("train", 1, root=root)


def test_synthetic_is_labelled_reproducible_and_disjoint():
    a, b = synthetic.generate("train"), synthetic.generate("test")
    assert a == synthetic.generate("train")
    assert all(r["synthetic"] for r in a + b)
    assert not {r["code"] for r in a} & {r["code"] for r in b}
    assert {r["label"] for r in a} == {0, 1}


@pytest.fixture(scope="module")
def bundle():
    rows = synthetic.generate("train")
    codes, y = [r["code"] for r in rows], [r["label"] for r in rows]
    vec, models = baseline.train(codes, y, 2000, 1)
    m = models["tfidf_logreg"]
    s = m.decision_function(vec.transform(codes))
    b = {"vectorizer": vec, "model": m, "calibrator": baseline.calibrate(s, y), "threshold": 0.5}
    return b, codes, y


def test_training_smoke_and_inference(bundle):
    b, codes, y = bundle
    p = baseline.probability(b, codes)
    assert ((p >= 0) & (p <= 1)).all()
    assert p[np.array(y) == 1].mean() > p[np.array(y) == 0].mean()


def test_predictor_loads_saved_model_and_explains(bundle, tmp_path):
    import joblib
    b, codes, y = bundle
    joblib.dump({"tfidf_logreg": b}, tmp_path / "baseline.joblib")
    res, _ = Predictor(tmp_path).predict(["void f(char *s) {\n  char buf[8];\n  strcpy(buf, s);\n}"])
    assert 0 <= res[0]["probability"] <= 1
    ex = Predictor(tmp_path).explain(b, "void f(char *s) {\n  char buf[8];\n  strcpy(buf, s);\n}")
    assert any("strcpy" in e["feature"] and 3 in e["lines"] for e in ex)


def test_predictor_without_model_never_guesses(tmp_path):
    res, warnings = Predictor(tmp_path).predict(["int f(){}"])
    assert res is None and "unavailable" in warnings[0]


def test_evaluation_known_values():
    m = metrics.binary([1, 1, 0, 0], [0.9, 0.2, 0.8, 0.1], 0.5)
    assert m["confusion_matrix"] == {"tn": 1, "fp": 1, "fn": 1, "tp": 1}
    assert m["precision"] == m["recall"] == m["f1"] == 0.5
    assert metrics.binary([0, 0], [0.1, 0.2], 0.5)["roc_auc"] is None


def test_paired_ranking():
    rows = [{"target": 1, "commit_id": "a"}, {"target": 0, "commit_id": "a"}]
    assert metrics.paired(rows, [0.9, 0.1])["ranking_accuracy"] == 1
    assert metrics.paired(rows, [0.5, 0.5])["ranking_accuracy"] == 0.5
