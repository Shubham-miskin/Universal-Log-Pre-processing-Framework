"""Run manifest persistence for auditable ingestion."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


def start_manifest(directory: str | Path, source: str, input_path: Path) -> tuple[str, Path]:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    run_id = str(uuid4())
    path = directory / f"{run_id}.json"
    record = {
        "run_id": run_id,
        "source": source,
        "input_path": str(input_path),
        "started_at": datetime.now(timezone.utc).isoformat(),
        "status": "running",
    }
    _write(path, record)
    return run_id, path


def finish_manifest(path: Path, summary: dict, status: str = "completed", error: str | None = None) -> None:
    record = {
        "run_id": path.stem,
        **summary,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "status": status,
    }
    if error:
        record["error"] = error
    _write(path, record)


def fail_manifest(
    path: Path,
    input_path: Path,
    source: str,
    status: str,
    error: str,
    checkpoint_path: Path | None = None,
) -> None:
    record = {
        "run_id": path.stem,
        "source": source,
        "input_path": str(input_path),
        "status": status,
        "error": error,
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }
    if checkpoint_path:
        record["checkpoint_path"] = str(checkpoint_path)
        if checkpoint_path.exists():
            try:
                with open(checkpoint_path, encoding="utf-8") as handle:
                    record["last_processed_line"] = json.load(handle).get("next_line", 0)
            except (OSError, ValueError):
                record["checkpoint_read_error"] = True
    _write(path, record)


def _write(path: Path, record: dict) -> None:
    temporary = path.with_suffix(".tmp")
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
