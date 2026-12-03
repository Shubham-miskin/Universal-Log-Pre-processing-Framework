"""
Quarantine layer: events that failed classification or parsing land here
instead of being dropped, with the reason, so nothing is ever lost.
"""
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ulpf.file_security import ensure_private_directory, open_private_file

QUARANTINE_DIR = Path("data/quarantine")
ensure_private_directory(QUARANTINE_DIR)


def write_quarantine_event(
    bronze_id: str,
    raw_payload: str,
    stage: str,
    reason: str,
    source_name: str,
    processing_state: str | None = None,
) -> dict:
    """
    Store a failed event with enough context to investigate or retry later.

    Args:
        bronze_id: stable event ID shared with a retry or successful event.
        raw_payload: the original raw text.
        stage: where it failed, e.g. "classifier", "parser", "normalizer".
        reason: human-readable failure reason (e.g. the parser's error message).
    """
    now = datetime.now(timezone.utc)
    record = {
        "quarantine_id": str(uuid.uuid4()),
        "bronze_id": bronze_id,
        "source_name": source_name,
        "stage": stage,
        "reason": reason,
        "retry_count": 0,
        "quarantined_at": now.isoformat(),
        "raw_payload": raw_payload,
    }
    if processing_state is not None:
        record["processing_state"] = processing_state

    # Same append-only, one-file-per-day pattern as the events output
    day_file = QUARANTINE_DIR / f"{now:%Y-%m-%d}.jsonl"
    with open_private_file(day_file, append=True) as f:
        f.write(json.dumps(record) + "\n")

    return record
