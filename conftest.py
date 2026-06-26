"""Put the repo root on sys.path so the top-level packages (harness, telemetry,
observability, data_plane, scripts, bench) import under a bare `pytest` run, not
only under `python -m pytest` (which adds cwd implicitly). Keeps the documented
`pytest tests/ --cov=...` command working from a clean shell."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
