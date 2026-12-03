"""
Reprocess command: re-run quarantined events through the pipeline.
Run it after fixing the cause (adding a mapping, correcting sources.yaml).
Events that succeed are written to events/ under their original event ID and
marked resolved; events that still fail stay in quarantine for next time.
"""
import json
import os
from datetime import datetime, timezone

from ulpf.orchestrator.pipeline import process_record
from ulpf.quarantine.writer import QUARANTINE_DIR

# Append-only log of quarantine records that have been fixed
RESOLVED_FILE = QUARANTINE_DIR / "resolved.jsonl"


def _read_jsonl(path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _resolved_ids() -> set[str]:
    if not RESOLVED_FILE.exists():
        return set()
    return {r["quarantine_id"] for r in _read_jsonl(RESOLVED_FILE)}


def reprocess(max_retries: int = 3) -> dict:
    """Retry unresolved quarantine records up to the configured limit."""
    if max_retries < 1:
        raise ValueError("max_retries must be positive")
    resolved = _resolved_ids()
    counts = {"retried": 0, "resolved": 0, "still_failing": 0, "retry_limit": 0}

    # Only the date-named quarantine files; resolved.jsonl must not match
    for path in sorted(QUARANTINE_DIR.glob("20??-??-??.jsonl")):
        records = _read_jsonl(path)
        changed = False
        for rec in records:
            if rec["quarantine_id"] in resolved:
                continue
            if rec.get("retry_count", 0) >= max_retries:
                counts["retry_limit"] += 1
                continue
            counts["retried"] += 1

            # Reuse the original event ID so retries remain traceable.
            result = process_record(rec["bronze_id"], rec["raw_payload"], rec.get("source_name", "unknown"))

            if result["status"] == "normalized":
                counts["resolved"] += 1
                with open(RESOLVED_FILE, "a", encoding="utf-8") as f:
                    f.write(json.dumps({
                        "quarantine_id": rec["quarantine_id"],
                        "bronze_id": rec["bronze_id"],
                        "resolved_at": datetime.now(timezone.utc).isoformat(),
                    }) + "\n")
            else:
                counts["still_failing"] += 1
                rec["retry_count"] = rec.get("retry_count", 0) + 1
                changed = True
                print(f"  still failing: {rec.get('source_name')} ({result['stage']}: {result['reason'][:60]})")
        if changed:
            temporary = path.with_suffix(path.suffix + ".tmp")
            with open(temporary, "w", encoding="utf-8") as handle:
                for record in records:
                    handle.write(json.dumps(record) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
    return counts


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-retries", type=int, default=3)
    print(reprocess(parser.parse_args().max_retries))