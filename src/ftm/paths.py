"""Repository paths used by notebooks and runners."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data" / "raw"
PROCESSED = ROOT / "data" / "processed"
RESULTS = ROOT / "results"
EXPERIMENTS = ROOT / "experiments"


def results_dir(name: str) -> Path:
    """Create and return results/<name>/."""
    path = RESULTS / name
    path.mkdir(parents=True, exist_ok=True)
    return path
