"""
Parquet export: turns the Bronze, Silver and Gold JSON Lines files into Parquet files
that SIEM and data lake tools (Spark, DuckDB, pandas, Trino...) can read directly.
Works fully offline.

Output (one file per layer per day, in Hive-style folders):
    data/parquet/bronze/date=2026-10-17/events.parquet
    data/parquet/silver/date=2026-10-17/events.parquet
    data/parquet/gold/date=2026-10-17/events.parquet
`date` is the day the event was ingested. Re-running replaces a day's file (no duplicates).

Columns follow the NormalizedEvent schema. Fields with no fixed shape are kept lossless as JSON text:
`unmapped_json` (all layers after Bronze) and `enrichment_json` (Gold). The MITRE tags are also
available as list columns (`mitre_tactics`, `mitre_technique_ids`). `bronze_id` joins any layer to Bronze.

Run:  uv run python -m ulpf.sinks.parquet_export [--layer bronze|silver|gold|all] [--date YYYY-MM-DD]
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from ulpf.normalize.schema import NormalizedEvent

DATA_DIR = Path("data")
OUT_DIR = DATA_DIR / "parquet"
LAYERS = ("bronze", "silver", "gold")
BATCH_ROWS = 10_000   # rows written at a time, so a big day never has to fit in memory

_S, _I = pa.string(), pa.int32()

# Must match NormalizedEvent (minus `unmapped`); check_schema_matches() fails loudly if it drifts
EVENT_FIELDS = [
    ("bronze_id", _S), ("source_name", _S), ("source_format", _S), ("schema_version", _S),
    ("time", _S), ("category", _S), ("activity", _S), ("severity_id", _I), ("action", _S),
    ("message", _S), ("src_ip", _S), ("src_port", _I), ("dst_ip", _S), ("dst_port", _I),
    ("protocol", _S), ("user", _S), ("hostname", _S), ("device_vendor", _S), ("device_product", _S),
]
BRONZE_SCHEMA = pa.schema([("bronze_id", _S), ("source_name", _S),
                           ("received_at", pa.timestamp("us", tz="UTC")), ("raw_payload", _S)])
SILVER_SCHEMA = pa.schema(EVENT_FIELDS + [("unmapped_json", _S)])
GOLD_SCHEMA = pa.schema(EVENT_FIELDS + [
    ("unmapped_json", _S), ("severity_label", _S), ("src_ip_scope", _S), ("dst_ip_scope", _S),
    ("src_country", _S), ("dst_country", _S),
    ("mitre_tactics", pa.list_(_S)), ("mitre_technique_ids", pa.list_(_S)), ("enrichment_json", _S),
])


def check_schema_matches(model_fields) -> None:
    """Stop with a clear message if NormalizedEvent changed but this file was not updated."""
    expected = {name for name, _ in EVENT_FIELDS}
    actual = set(model_fields) - {"unmapped"}
    if expected != actual:
        raise ValueError(
            "ulpf/normalize/schema.py and ulpf/sinks/parquet_export.py disagree. "
            f"Only in schema.py: {sorted(actual - expected)}; only in parquet_export.py: {sorted(expected - actual)}. "
            "Update EVENT_FIELDS in parquet_export.py."
        )


def _bronze_row(d: dict) -> dict:
    return {"bronze_id": d["bronze_id"], "source_name": d["source_name"],
            "received_at": datetime.fromisoformat(d["received_at"]), "raw_payload": d["raw_payload"]}


def _silver_row(d: dict) -> dict:
    row = {name: d.get(name) for name, _ in EVENT_FIELDS}
    row["unmapped_json"] = json.dumps(d.get("unmapped", {}), ensure_ascii=False)
    return row


def _gold_row(d: dict) -> dict:
    row = _silver_row(d)
    e = d.get("enrichment", {})
    mitre = e.get("mitre", [])
    row.update(
        severity_label=e.get("severity_label"), src_ip_scope=e.get("src_ip_scope"),
        dst_ip_scope=e.get("dst_ip_scope"), src_country=e.get("src_country"),
        dst_country=e.get("dst_country"),
        mitre_tactics=[m["tactic"] for m in mitre],
        mitre_technique_ids=[m["technique_id"] for m in mitre],
        enrichment_json=json.dumps(e, ensure_ascii=False),
    )
    return row


SPEC = {"bronze": (BRONZE_SCHEMA, _bronze_row), "silver": (SILVER_SCHEMA, _silver_row),
        "gold": (GOLD_SCHEMA, _gold_row)}


def _kb(path: Path) -> float:
    return round(path.stat().st_size / 1024, 1)


def export_file(layer: str, jsonl_path: Path, out_path: Path, batch_rows: int = BATCH_ROWS) -> dict:
    """Convert one JSON Lines file to one Parquet file. Lines that cannot be read are counted, not hidden."""
    schema, build = SPEC[layer]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_name(out_path.name + ".tmp")   # write aside, then swap in, so a crash leaves the old file intact

    lines = rows = 0
    bad: list[str] = []
    batch: list[dict] = []
    writer = pq.ParquetWriter(tmp, schema, compression="snappy")
    try:
        with open(jsonl_path, encoding="utf-8") as f:
            for number, line in enumerate(f, 1):
                if not line.strip():
                    continue
                lines += 1
                try:
                    batch.append(build(json.loads(line)))
                except (ValueError, KeyError, TypeError) as e:   # includes broken JSON
                    bad.append(f"line {number}: {type(e).__name__}: {str(e)[:60]}")
                    continue
                if len(batch) >= batch_rows:
                    writer.write_table(pa.Table.from_pylist(batch, schema=schema))
                    rows += len(batch)
                    batch = []
        if batch:
            writer.write_table(pa.Table.from_pylist(batch, schema=schema))
            rows += len(batch)
        writer.close()
    except BaseException:
        writer.close()
        tmp.unlink(missing_ok=True)
        raise

    if rows == 0:                       # nothing usable: do not leave an empty file behind
        tmp.unlink(missing_ok=True)
        return {"lines": lines, "rows": 0, "bad": bad, "jsonl_kb": _kb(jsonl_path), "parquet_kb": 0}

    # Check what was written before it replaces anything
    written = pq.ParquetFile(tmp).metadata.num_rows
    if written != rows or rows + len(bad) != lines:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"{jsonl_path}: counts do not add up (lines {lines}, rows {rows}, "
                           f"bad {len(bad)}, in file {written})")
    os.replace(tmp, out_path)
    return {"lines": lines, "rows": rows, "bad": bad,
            "jsonl_kb": _kb(jsonl_path), "parquet_kb": _kb(out_path)}


def export_all(layers=LAYERS, date: str | None = None) -> list[dict]:
    """Export every day file of the given layers. Returns one summary per file."""
    check_schema_matches(NormalizedEvent.model_fields)
    results = []
    for layer in layers:
        for path in sorted((DATA_DIR / layer).glob("*.jsonl")):
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", path.stem) or (date and path.stem != date):
                continue
            out = OUT_DIR / layer / f"date={path.stem}" / "events.parquet"
            results.append({"layer": layer, "date": path.stem, "out": out, **export_file(layer, path, out)})
    return results


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Export Bronze/Silver/Gold JSON Lines to Parquet.")
    ap.add_argument("--layer", choices=[*LAYERS, "all"], default="all")
    ap.add_argument("--date", help="only this day, e.g. 2026-10-17")
    args = ap.parse_args()

    try:
        results = export_all(LAYERS if args.layer == "all" else (args.layer,), args.date)
    except (ValueError, RuntimeError) as e:
        sys.exit(f"Export stopped: {e}")

    if not results:
        sys.exit("No Bronze/Silver/Gold day files found to export. Run the pipeline first.")
    print(f"{'layer':7} {'date':10} {'rows':>8} {'jsonl':>10} {'parquet':>10}  smaller")
    problems = 0
    for r in results:
        ratio = f"{r['jsonl_kb'] / r['parquet_kb']:.1f}x" if r["parquet_kb"] else "-"
        print(f"{r['layer']:7} {r['date']:10} {r['rows']:8d} {r['jsonl_kb']:8.1f}KB {r['parquet_kb']:8.1f}KB  {ratio}")
        for b in r["bad"][:3]:
            print(f"        skipped {b}")
        problems += len(r["bad"])
    print(f"\nOutput folder: {OUT_DIR}")
    if problems:
        sys.exit(f"{problems} line(s) could not be read and were skipped (listed above).")
