# Architecture

```
Browser (React, Monaco)                      127.0.0.1:5173
   | /api (Vite proxy)
FastAPI  validation, limits, reports         127.0.0.1:8000
   |-- SQLite or PostgreSQL (SQLAlchemy)
   |-- Engine (codelens_security)
   |     |-- tree-sitter rules               always available, in process
   |     |-- Semgrep, local rules file       optional subprocess
   |     |-- Cppcheck                        optional subprocess
   |     `-- Predictor (codelens_ml)         optional
   |           |-- TF-IDF + logistic regression, in process
   |           |-- CWE classifier (abstains when unsure)
   |           `-- CodeBERT worker           optional process, separate venv
   `-- Jobs: fixed train/evaluate commands, one at a time
```

## Decisions

- **Separate venvs** for PyTorch and Semgrep. The core never depends on them, and a crash there cannot stop the API.
- **CODELENS_HOME** holds the dataset, models, database and logs. Here it is outside OneDrive, to avoid syncing gigabytes.
- **Fusion.** Static finding inside an ML-flagged function: `combined`. ML alone: one function-wide finding, severity at most
  medium, no line claim. The other case is `static`.
- **Confidence** is a calibrated probability for ML, and an author estimate for rules. The UI labels which one it is.
- **Schema.** Tables are created at startup with a version row. A version mismatch stops startup instead of altering data.

## Adding Python or Java

Add the grammar to `rules.LANGS` and extensions to `engine.LANGUAGES`, write rules for that syntax tree, and train on a dataset of that
language. The existing models are C/C++ only and must not be applied to others.
