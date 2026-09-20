"""
Bronze layer: immutable raw event storage.
Every incoming log — regardless of format — is written here first,
verbatim, with a unique ID that downstream layers reference forever.
"""

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

BRONZE_DIR = Path("data/bronze")
BRONZE_DIR.mkdir(parents=True, exist_ok=True)

def write_bronze_event(raw_payload: str, source_name: str) -> dict:
    """
    Store a raw log line/payload immutably in the Bronze layer.

    Args:
        raw_payload: the exact, untouched log text as received.
        source_name: logical name of the source (e.g. 'firewall-edge-01').

    Returns:
        The bronze record dict, including the bronze_id every
        downstream (Silver/Gold/Quarantine) record must reference.
    """

    # Generate a unique ID for this raw event — every downstream record will reference it
    bronze_id = str(uuid.uuid4())

    # Build the bronze record: raw payload plus metadata, nothing parsed or interpreted yet
    record = {
        "bronze_id": bronze_id,
        "source_name": source_name,
        "received_at": datetime.now(timezone.utc).isoformat(),
        "raw_payload": raw_payload,
    }

    # One JSONL file per UTC day keeps this simple and append-only
    day_file = BRONZE_DIR / f"{datetime.now(timezone.utc):%Y-%m-%d}.jsonl"
    with open(day_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")

    # Hand back the full record so the caller
    return record
