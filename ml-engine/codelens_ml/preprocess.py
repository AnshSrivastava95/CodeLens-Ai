"""Normalize PrimeVul, remove duplicates and cross-split leakage, and write JSONL splits.

Official splits are kept. A sample that leaks between splits is removed from the
lower-priority one (test > validation > train).
"""
import argparse
import csv
import json
from collections import Counter, defaultdict

import numpy as np

from . import config
from .dedup import cross_split_near_duplicates, exact_hash, minhash, tokens
from .download import FILES, SOURCE, is_valid

SPLITS = [("test", "primevul_test.jsonl"), ("validation", "primevul_valid.jsonl"), ("train", "primevul_train.jsonl")]
NEAR_DUP_THRESHOLD = 0.85


def clean(v):
    return None if v in (None, "", "None") else v


def normalize(row, split):
    cwes = row.get("cwe") or []
    return {
        "sample_id": f"primevul-{row['idx']}", "code": row["func"], "language": "c/cpp",
        "label": int(row["target"]), "cwe_id": cwes[0] if len(cwes) == 1 else None, "cwe_ids": cwes,
        "cve_id": clean(row.get("cve")), "project": clean(row.get("project")),
        "commit_id": clean(row.get("commit_id")), "file_path": clean(row.get("file_name")),
        "source_dataset": "PrimeVul-v0.1", "split": split, "synthetic": False,
        "metadata": {"commit_url": clean(row.get("commit_url")), "func_hash": str(row.get("func_hash"))},
    }


def read_rows(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    yield None


def valid_row(row):
    return (row is not None and isinstance(row.get("func"), str) and bool(row["func"].strip())
            and row.get("target") in (0, 1) and bool(tokens(row["func"])))


def run(sources, out_dir, summary_dir, source_info=SOURCE):
    """sources: [(split, path)] in priority order. Two passes, so code is never all in RAM."""
    stats = {s: Counter() for s, _ in sources}
    meta, sigs = [], []  # meta: (split_no, label, hash, commit)
    for no, (split, path) in enumerate(sources):
        for row in read_rows(path):
            stats[split]["raw"] += 1
            if not valid_row(row):
                stats[split]["invalid"] += 1
                meta.append(None)
                sigs.append(np.zeros(32, np.uint32))
                continue
            toks = tokens(row["func"])
            meta.append((no, row["target"], exact_hash(toks), (clean(row.get("project")), clean(row.get("commit_id")))))
            sigs.append(minhash(toks))
        print(f"fingerprinted {split}: {stats[split]['raw']}", flush=True)

    keep = np.array([m is not None for m in meta])

    def drop(i, reason):
        keep[i] = False
        stats[sources[meta[i][0]][0]][reason] += 1

    labels = defaultdict(set)
    for m in meta:
        if m:
            labels[m[2]].add(m[1])
    seen = set()
    for i, m in enumerate(meta):
        if not m:
            continue
        if len(labels[m[2]]) > 1:
            drop(i, "conflicting_label_duplicates")
        elif m[2] in seen:
            drop(i, "exact_duplicates")
        else:
            seen.add(m[2])
    commits = [set() for _ in sources]
    for i, m in enumerate(meta):
        if keep[i] and m[3][1]:
            if any(m[3] in commits[n] for n in range(m[0])):
                drop(i, "commit_overlap")
            else:
                commits[m[0]].add(m[3])
    idx = np.flatnonzero(keep)
    order = np.array([meta[i][0] for i in idx])
    for j in cross_split_near_duplicates(np.stack([sigs[i] for i in idx]), order, NEAR_DUP_THRESHOLD):
        drop(int(idx[j]), "near_duplicates")
    del sigs

    out_dir.mkdir(parents=True, exist_ok=True)
    summary_dir.mkdir(parents=True, exist_ok=True)
    i, summary, classes, projects = 0, {}, [], {}
    for split, path in sources:
        n, cwe, projects[split], no_cwe, multi = Counter(), Counter(), set(), 0, 0
        with open(out_dir / f"{split}.jsonl", "w", encoding="utf-8") as f:
            for row in read_rows(path):
                if keep[i]:
                    rec = normalize(row, split)
                    f.write(json.dumps(rec) + "\n")
                    n[rec["label"]] += 1
                    projects[split].add(rec["project"])
                    if rec["label"]:
                        cwe.update(rec["cwe_ids"])
                        no_cwe += not rec["cwe_ids"]
                        multi += len(rec["cwe_ids"]) > 1
                i += 1
        summary[split] = {"records": n[0] + n[1], "vulnerable": n[1], "non_vulnerable": n[0],
                          "projects": len(projects[split]), "vulnerable_without_cwe": no_cwe,
                          "vulnerable_multi_cwe": multi}
        classes += [(split, "label", "vulnerable", n[1]), (split, "label", "non_vulnerable", n[0])]
        classes += [(split, "cwe", c, k) for c, k in cwe.most_common()]
    report = {
        "seed": config.SEED, "near_duplicate_threshold": NEAR_DUP_THRESHOLD,
        "splits": {k: dict(v) for k, v in stats.items()},
        "project_overlap_test_train": {"shared": len(projects["test"] & projects["train"]),
                                       "test_projects": len(projects["test"])},
        "notes": ["Official splits retained; projects may appear in several splits.",
                  "Near-duplicates are estimated with MinHash, so detection is approximate.",
                  "Near-duplicates inside one split (e.g. vulnerable/patched pairs) are kept."],
    }
    (summary_dir / "dataset_summary.json").write_text(json.dumps({"source": source_info, "splits": summary}, indent=2))
    (summary_dir / "preprocessing_report.json").write_text(json.dumps(report, indent=2))
    with open(summary_dir / "class_distribution.csv", "w", newline="") as f:
        csv.writer(f).writerows([("split", "kind", "class", "count"), *classes])
    return summary, report


def verify(out_dir):
    """Re-check the written files independently. Every returned leak count must be 0."""
    hashes, commits = {}, {}
    for split in ("train", "validation", "test"):
        hs, cs = set(), set()
        for r in read_rows(out_dir / f"{split}.jsonl"):
            hs.add(exact_hash(tokens(r["code"])))
            if r["commit_id"]:
                cs.add((r["project"], r["commit_id"]))
        hashes[split], commits[split] = hs, cs
    leaks = {}
    for a, b in (("train", "test"), ("train", "validation"), ("validation", "test")):
        leaks[f"{a}/{b} exact"] = len(hashes[a] & hashes[b])
        leaks[f"{a}/{b} commit"] = len(commits[a] & commits[b])
    return leaks


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--verify-only", action="store_true")
    args = ap.parse_args()
    config.ensure_dirs()
    if not args.verify_only:
        for _, name in SPLITS:
            if not is_valid(config.RAW / name, *FILES[name]):
                raise SystemExit(f"{name} missing or invalid. Run: python -m codelens_ml.download")
        summary, report = run([(s, config.RAW / n) for s, n in SPLITS], config.PROCESSED, config.SUMMARIES)
        print(json.dumps({"summary": summary, "report": report}, indent=1))
    leaks = verify(config.PROCESSED)
    print("leakage check:", leaks)
    (config.SUMMARIES / "leakage_check.json").write_text(json.dumps(leaks, indent=2))
    if any(leaks.values()):
        raise SystemExit("LEAKAGE DETECTED")


if __name__ == "__main__":
    main()
