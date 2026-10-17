"""
Reprocess command: re-run quarantined events through the pipeline.
Run it after fixing the cause (adding a mapping, correcting sources.yaml).
Events that succeed are written to Silver/Gold under their ORIGINAL bronze_id
and marked resolved; events that still fail stay in quarantine for next time.
"""
import json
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


def reprocess() -> dict:
    """Retry every unresolved quarantined event once and report the counts."""
    resolved = _resolved_ids()
    counts = {"retried": 0, "resolved": 0, "still_failing": 0}

    # Only the date-named quarantine files; resolved.jsonl must not match
    for path in sorted(QUARANTINE_DIR.glob("20??-??-??.jsonl")):
        for rec in _read_jsonl(path):
            if rec["quarantine_id"] in resolved:
                continue
            counts["retried"] += 1

            # Reuse the original bronze_id: no new Bronze entry is written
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
                print(f"  still failing: {rec.get('source_name')} ({result['stage']}: {result['reason'][:60]})")
    return counts


if __name__ == "__main__":
    print(reprocess())