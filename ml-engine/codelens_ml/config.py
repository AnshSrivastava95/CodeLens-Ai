"""Paths and constants. Environment variables override the project's .env file."""
import os
from pathlib import Path

ML_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = ML_ROOT.parent
SEED = 42


def setting(name: str, default: str = "") -> str:
    if os.environ.get(name):
        return os.environ[name]
    # Secrets live outside the project, which may be inside a synced folder.
    secret = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "CodeLensX" / "secrets.env"
    for env in (secret, PROJECT_ROOT / ".env"):
        if not env.exists():
            continue
        for line in env.read_text(encoding="utf-8-sig").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == name and value.strip():
                return value.strip()
    return default


HOME = Path(setting("CODELENS_HOME", str(ML_ROOT)))
DATA = HOME / "data"
RAW, PROCESSED, SYNTHETIC = DATA / "raw", DATA / "processed", DATA / "synthetic"
MODELS = HOME / "models"
REPORTS = ML_ROOT / "reports"  # small files: kept in the project
SUMMARIES = ML_ROOT / "data" / "processed"


def ensure_dirs() -> None:
    for p in (RAW, PROCESSED, SYNTHETIC, MODELS, REPORTS, SUMMARIES):
        p.mkdir(parents=True, exist_ok=True)
