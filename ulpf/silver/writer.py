"""
Silver layer: normalized events, one JSON object per line.
Same append-only, one-file-per-day pattern as Bronze.
"""
from datetime import datetime, timezone
from pathlib import Path

from ulpf.normalize.schema import NormalizedEvent

SILVER_DIR = Path("data/silver")
SILVER_DIR.mkdir(parents=True, exist_ok=True)


def write_silver_event(event: NormalizedEvent) -> None:
    """Append one normalized event to today's Silver file."""
    day_file = SILVER_DIR / f"{datetime.now(timezone.utc):%Y-%m-%d}.jsonl"
    with open(day_file, "a", encoding="utf-8") as f:
        f.write(event.model_dump_json(exclude_none=True) + "\n")