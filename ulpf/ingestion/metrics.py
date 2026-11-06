"""Atomic machine-readable ingestion metrics."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


def write_metrics(
    directory: str | Path,
    summary: dict,
    run_id: str | None = None,
    status: str = "completed",
    error: str | None = None,
) -> Path:
    """Write one JSON metrics document and return its path."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    identifier = run_id or str(uuid4())
    record = {
        "metrics_version": "1.0",
        "run_id": identifier,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": status,
        **summary,
    }
    if error:
        record["error"] = error
    path = directory / f"{identifier}.json"
    temporary = path.with_suffix(".tmp")
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    return path
