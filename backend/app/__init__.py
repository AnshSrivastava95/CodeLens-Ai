"""CodeLens X API."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT / "ml-engine", ROOT / "security-engine"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
