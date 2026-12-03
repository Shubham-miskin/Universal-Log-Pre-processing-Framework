"""Atomic machine-readable ingestion metrics."""
import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from ulpf.file_security import atomic_write_private, ensure_private_directory


def write_metrics(
    directory: str | Path,
    summary: dict,
    run_id: str | None = None,
    status: str = "completed",
    error: str | None = None,
) -> Path:
    """Write one JSON metrics document and return its path."""
    directory = Path(directory)
    ensure_private_directory(directory)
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
    return atomic_write_private(
        path,
        lambda handle: json.dump(record, handle, indent=2),
    )
