# Dataset guide

## PrimeVul v0.1

- Origin: https://github.com/DLVulDet/PrimeVul (Ding et al., ICSE 2025), MIT license. The functions come from third-party projects
  that keep their own licenses, so do not redistribute them as your own.
- The authors distribute it through Google Drive. We use the mirror `colin/PrimeVul` at a pinned commit and verify size and SHA-256.
  The hashes are the mirror's; they prove integrity, not that the mirror equals the original.
- Labels: `target` 1 = changed by a vulnerability fix, 0 = not. They derive from commits and contain some noise.
- v0.1 includes only vulnerabilities whose metadata could be retrieved, so it is smaller than the paper's dataset.

```powershell
cd ml-engine
.\venv\Scripts\python.exe -m codelens_ml.download
.\venv\Scripts\python.exe -m codelens_ml.preprocess
.\venv\Scripts\python.exe -m codelens_ml.preprocess --verify-only
```

## Preprocessing

Official splits are kept. Invalid rows, duplicates with conflicting labels, exact duplicates (ignoring comments and whitespace), commit
overlap and cross-split near-duplicates are removed from the lower-priority split (test > validation > train).

| Split | Raw | Kept | Vulnerable | Invalid | Conflicting | Exact dup. | Commit overlap | Near dup. |
|---|---|---|---|---|---|---|---|---|
| train | 175,797 | 171,376 | 4,456 | 7 | 103 | 698 | 60 | 3,553 |
| validation | 23,948 | 23,537 | 571 | 0 | 4 | 13 | 0 | 394 |
| test | 24,788 | 24,778 | 546 | 0 | 5 | 5 | 0 | 0 |

Limits: near-duplicate detection (MinHash, 32 permutations, 0.85) is approximate. 144 of 220 test projects also appear in training, so
results do not measure generalization to unseen projects.

## Schema

`sample_id, code, language, label, cwe_id (only if exactly one), cwe_ids, cve_id, project, commit_id, file_path, source_dataset, split,
synthetic, metadata`. Unknown values are null.

## Outputs

`CODELENS_HOME\data\processed`: train, validation and test `.jsonl`. `CODELENS_HOME\data\synthetic`: synthetic files.
`ml-engine\data\processed`: summary, class distribution, preprocessing report, leakage check, source manifest.

## Synthetic data

`python -m codelens_ml.synthetic` creates paired safe/vulnerable C functions with `synthetic: true`. Train and test use different templates
and names. They are never used for training the shipped models and are always reported separately. CWE-89 samples are Python, exported for future use.

## Other datasets

BigVul, Devign and DiverseVul are **not** integrated. PrimeVul already reuses much of their data, so merging them needs cross-dataset
deduplication and label reconciliation first.
