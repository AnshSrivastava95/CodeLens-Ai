# CodeLens X

Local C/C++ security analysis that combines static analysis with machine learning and shows its evidence and error rates.
It costs nothing to run, needs no API key and never executes submitted code.

**Status: research prototype.** Findings are potential issues for review. The ML models have low precision
([measured results](docs/MODEL_EVALUATION.md)). No tool finds every vulnerability.

## Quick start (Windows PowerShell)

Requires Python 3.11 and Node.js 22 or newer.

```powershell
cd $HOME\OneDrive\Desktop\codelens-x
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 -Semgrep
powershell -ExecutionPolicy Bypass -File scripts\start.ps1     # then open http://127.0.0.1:5173
powershell -ExecutionPolicy Bypass -File scripts\test.ps1      # all tests and the frontend build
```

`-Semgrep` and `-Transformer` are optional. Static analysis works with no trained model.

## Data and models

```powershell
cd ml-engine
.\venv\Scripts\python.exe -m codelens_ml.download      # 607 MB, SHA-256 verified
.\venv\Scripts\python.exe -m codelens_ml.preprocess
.\venv\Scripts\python.exe -m codelens_ml.synthetic
.\venv\Scripts\python.exe -m codelens_ml.baseline
.\venv\Scripts\python.exe -m codelens_ml.cwe
```

CodeBERT (optional): see [docs/ML_PIPELINE.md](docs/ML_PIPELINE.md).

## Layout

| Folder | Content |
|---|---|
| `backend/app` | FastAPI, SQLAlchemy, exports, training jobs |
| `frontend/src` | React, TypeScript, Monaco, Recharts |
| `ml-engine/codelens_ml` | Dataset pipeline, models, evaluation, inference |
| `security-engine/codelens_security` | Tree-sitter rules, Semgrep/Cppcheck adapters, remediation |
| `ml-engine/reports` | Measured metrics and plots |
| `tests` | Python tests (frontend tests are in `frontend/src`) |

Docs: [architecture](docs/ARCHITECTURE.md), [datasets](docs/DATASET_GUIDE.md), [ML](docs/ML_PIPELINE.md), [API](docs/API_DOCUMENTATION.md),
[security](docs/SECURITY_DESIGN.md), [database and deployment](docs/DEPLOYMENT.md), [evaluation](docs/MODEL_EVALUATION.md), [development](docs/DEVELOPMENT_GUIDE.md), [status](PROJECT_STATUS.md).
