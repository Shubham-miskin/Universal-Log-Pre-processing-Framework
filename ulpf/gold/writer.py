"""
Gold layer: enriched events, same append-only one-file-per-day pattern.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

GOLD_DIR = Path("data/gold")
GOLD_DIR.mkdir(parents=True, exist_ok=True)


def write_gold_record(record: dict) -> None:
    """Append one enriched record to today's Gold file."""
    day_file = GOLD_DIR / f"{datetime.now(timezone.utc):%Y-%m-%d}.jsonl"
    with open(day_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")