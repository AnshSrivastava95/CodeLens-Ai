# Project status

Updated 2026-11-30. All nine phases have a working implementation. This is a research prototype, not a production scanner.

## Verified

- PrimeVul download (SHA-256), preprocessing and leakage checks (all zero); synthetic generation.
- Baselines, CWE classifier and CodeBERT (RTX 2050) trained and evaluated. Static rules evaluated on real data.
- 114 Python tests (SQLite and PostgreSQL 16), 28 frontend tests and the production build pass through `scripts\test.ps1`.
- `scripts\start.ps1`, the end-to-end smoke test with CodeBERT, an evaluation job started through the API, and the main pages in
  headless Edge (no console errors or external requests; no horizontal overflow at 390 px).

## Not verified

- `scripts\setup.ps1` on a clean computer (its packages were installed with equivalent commands).
- Neon or another hosted PostgreSQL, a public deployment, the login pages in a real browser, Cppcheck (not installed), GraphCodeBERT, training started from the web page, scans of large projects.

## Incomplete or weak

- Detection quality is low everywhere; see `docs\MODEL_EVALUATION.md`.
- The CWE classifier abstains on every input.
- No token attribution for CodeBERT, and no ML line-level localization.
- Analysis is per function: no data flow across functions or files.
- Python and Java are not supported. BigVul, Devign and DiverseVul are not integrated. No Docker files, email verification or reset emails.
- Remediation is template-based. It does not rewrite the user's own code.

## Decisions

- Login and per-user data added. Schema v2 uses `codelens_v2.db` or PostgreSQL; the old `codelens.db` is untouched.
- Data, models, database, PyTorch and Semgrep are in `%LOCALAPPDATA%\CodeLensX`, set in `.env`, to keep them out of OneDrive.
- `ml-engine\venv` was kept and extended. `verify_environment.py` is unchanged.

## Next exact task

Improve detection: train with patched counterparts as hard negatives, then compare the paired metric on **validation**. The test split has already
been reported on, so do not tune against it.
