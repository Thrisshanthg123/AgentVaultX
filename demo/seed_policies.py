"""Repository-root CLI wrapper to seed example agents and policies into metadata DB.

Usage (from repository root):
    python demo/seed_policies.py
"""

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_PATH = REPO_ROOT / "backend"
if str(BACKEND_PATH) not in sys.path:
    sys.path.insert(0, str(BACKEND_PATH))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(BACKEND_PATH / ".env")
load_dotenv(REPO_ROOT / ".env")

from app.seed_policies import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
