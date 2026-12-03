"""
File ingestion: send every line of a log file (or every .log/.txt file in a folder)
through the pipeline.

For a source whose logs are in an unknown format, it first learns how to read that source
from the first 200 lines (see ulpf/parsers/unknown_profile.py), then processes the whole file.
Each line is processed into one final lossless event record.

Notes:
- Bytes that are not valid UTF-8 are replaced while reading.
- One line = one event. Multi-line events (such as stack traces) are not joined.

Run:  uv run python -m ulpf.ingestion.file_ingest --path <file or folder> [--source <name>]
"""
import argparse
import sys
import time
import uuid
import hashlib
import re
from collections import Counter
from itertools import islice
from pathlib import Path

from ulpf.classifier.format_detector import classify
from ulpf.file_security import is_link_or_junction
from ulpf.orchestrator.pipeline import process_line, process_record
from ulpf.orchestrator.sources import get_source_config
import ulpf.events.writer as events_writer
from ulpf.events.writer import EventWriter
from ulpf.ingestion.input import DEFAULT_MAX_LINE_LENGTH, iter_log_lines
from ulpf.ingestion.checkpoint import load_checkpoint, save_checkpoint
from ulpf.ingestion.dedup import DedupIndex
from ulpf.ingestion.manifest import fail_manifest, finish_manifest, start_manifest
from ulpf.ingestion.metrics import write_metrics
from ulpf.ingestion.safety import ensure_free_space, remove_expired_files
import ulpf.quarantine.writer as quarantine_writer
from ulpf.parsers.unknown_profile import SAMPLE_LINES, get_profile, learn_profile
from ulpf.parsers.context import ParseContext
from ulpf.parsers.native.zeek_parser import is_zeek_line, parse_zeek
from ulpf.quarantine.writer import write_quarantine_event

LOG_SUFFIXES = {".log", ".txt", ".gz"}   # .gz is accepted for compressed log files
PROGRESS_EVERY = 1000


def _partition_value(value: str) -> str:
    """Keep user-controlled source names safe and portable as directory names."""
    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")
    return sanitized or "unknown"


def _read_lines(path: Path, max_line_length: int = DEFAULT_MAX_LINE_LENGTH):
    """Yield lines one at a time, so a big file never has to fit in memory."""
    yield from iter_log_lines(path, max_line_length)


def _prepare_profile(source_name: str, sample: list[str]) -> str:
    """Learn how to read this source if its logs are in an unknown format. Returns a short status."""
    config = get_source_config(source_name)
    if config.get("header_regex"):
        return "header_regex from sources.yaml"
    declared = config.get("format")
    if declared not in (None, "unknown"):
        return f"format fixed to '{declared}'; nothing to learn"
    if not sample:
        return "no lines"

    # No declared format: only learn if most sample lines are not recognised by the classifier
    if declared is None:
        unknown = sum(classify(line)["format"] == "unknown" for line in sample)
        if unknown < len(sample) / 2:
            return "mostly known formats; nothing to learn"

    if get_profile(source_name).get("learned"):
        return "profile learned earlier (reused)"
    profile = learn_profile(source_name, sample)
    if not profile["learned"]:
        return f"default profile ({profile['note']})"
    return f"learned: cut {profile['k']} leading words"


def _ingest_file(
    path,
    source_name: str | None = None,
    max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
    deduplicate: bool = False,
    checkpoint_path: str | Path | None = None,
    dedup_index_path: str | Path | None = None,
    output_max_records: int | None = None,
    output_max_bytes: int | None = None,
    manifest_dir: str | Path | None = None,
    _run_id: str | None = None,
    _manifest_path: Path | None = None,
    metrics_dir: str | Path | None = None,
    partition_output: bool = False,
    retention_deleted: dict[str, int] | None = None,
) -> dict:
    """Run every line of one file through the pipeline and return a summary."""
    path = Path(path)
    if is_link_or_junction(path):
        raise ValueError("Input file must not be a symbolic link or junction")
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    source = source_name or path.stem
    manifest_path = _manifest_path
    run_id = _run_id
    checkpoint = Path(checkpoint_path) if checkpoint_path else None
    start_line = load_checkpoint(checkpoint, path, source) if checkpoint else 0

    # Look at the first lines before processing, to learn the source's profile if needed
    sample = list(islice((x.payload for x in _read_lines(path, max_line_length) if x.payload.strip()), SAMPLE_LINES))
    profile_note = _prepare_profile(source, sample)

    counts, formats, reasons = Counter(), Counter(), Counter()
    parsers, quality_statuses, field_counts = Counter(), Counter(), Counter()
    processing_state_counts, processing_stage_counts = Counter(), Counter()
    seen_hashes: set[str] = set()
    persistent_dedup = (
        DedupIndex(dedup_index_path)
        if dedup_index_path and deduplicate
        else None
    )
    context = ParseContext(source_name=source)
    start = time.perf_counter()
    output_directory = None
    if partition_output:
        output_directory = events_writer.EVENTS_DIR / f"source={_partition_value(source)}" / (
            f"date={time.strftime('%Y-%m-%d', time.gmtime())}"
        )
    with EventWriter(
        output_directory,
        max_records=output_max_records,
        max_bytes=output_max_bytes,
    ) as event_writer:
        with persistent_dedup or _NullContext() as dedup:
            for line_number, input_line in enumerate(
                _read_lines(path, max_line_length),
            ):
                if line_number < start_line:
                        if input_line.payload.strip():
                            if deduplicate:
                                digest = hashlib.sha256(input_line.payload.encode("utf-8")).hexdigest()
                                seen_hashes.add(digest)
                                if persistent_dedup:
                                    dedup.seen_or_add(source, input_line.payload)
                            if is_zeek_line(input_line.payload, context):
                                parse_zeek(input_line.payload, str(uuid.uuid4()), context)
                            else:
                                process_record(
                                    str(uuid.uuid4()),
                                    input_line.payload,
                                    source,
                                    context=context,
                                    event_writer=lambda _: None,
                                )
                        continue
                counts["input"] += 1
                line = input_line.payload
                if not line.strip():
                        counts["blank"] += 1
                        if checkpoint:
                            save_checkpoint(checkpoint, path, source, line_number + 1)
                        continue
                if deduplicate:
                    digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
                    duplicate = digest in seen_hashes
                    if persistent_dedup:
                        duplicate = duplicate or dedup.contains(source, line)
                    if duplicate:
                        counts["duplicate"] += 1
                        if checkpoint:
                            save_checkpoint(checkpoint, path, source, line_number + 1)
                        continue
                    seen_hashes.add(digest)
                processing_stage_counts["accepted"] += 1
                if input_line.error:
                    write_quarantine_event(
                        str(uuid.uuid4()),
                        line,
                        "input",
                        input_line.error,
                        source,
                        "accepted",
                    )
                    result = {
                        "status": "quarantined",
                        "quality_status": "quarantined",
                        "processing_state": "accepted",
                        "format": "unknown",
                        "stage": "input",
                        "reason": input_line.error,
                    }
                else:
                    result = process_line(
                        line,
                        source,
                        context=context,
                        event_writer=event_writer.write,
                    )
                if persistent_dedup:
                    dedup.add(source, line)
                processing_state = result.get("processing_state", "accepted")
                processing_state_counts[processing_state] += 1
                if processing_state != "accepted":
                    processing_stage_counts["parsed"] += 1
                if processing_state in {"mapped", "semantically_validated"}:
                    processing_stage_counts["mapped"] += 1
                if processing_state == "semantically_validated":
                    processing_stage_counts["semantically_validated"] += 1
                if processing_state == "parsed_unmapped":
                    processing_stage_counts["parsed_unmapped"] += 1
                counts[result["status"]] += 1
                formats[result["format"]] += 1
                if result.get("parser_name"):
                        parsers[result["parser_name"]] += 1
                quality_statuses[result.get("quality_status", result["status"])] += 1
                event = result.get("event")
                if event is not None:
                        for field in ("time", "src_ip", "src_port", "dst_ip", "dst_port", "protocol"):
                            if getattr(event, field) is not None:
                                field_counts[field] += 1
                if result["status"] == "quarantined":
                        reasons[f"{result['stage']}: {result['reason'][:60]}"] += 1
                done = counts["normalized"] + counts["quarantined"]
                if done % PROGRESS_EVERY == 0:
                        print(f"  ... {done} lines", flush=True)
                if checkpoint:
                        save_checkpoint(checkpoint, path, source, line_number + 1)
    seconds = time.perf_counter() - start
    if checkpoint:
        checkpoint.unlink(missing_ok=True)

    done = counts["normalized"] + counts["quarantined"]
    state_names = (
        "accepted",
        "parsed",
        "mapped",
        "semantically_validated",
        "parsed_unmapped",
    )
    stage_summary = {
        state: processing_stage_counts[state] for state in state_names
    }
    terminal_state_summary = {
        state: processing_state_counts[state] for state in state_names
    }
    summary = {"file": str(path), "source": source, "profile": profile_note,
            "run_id": run_id, "input_bytes": path.stat().st_size,
            "input_lines": counts["input"],
            "output_files": [str(output) for output in event_writer.files],
            "lines": done, "blank": counts["blank"],
            "duplicates": counts["duplicate"],
            "normalized": counts["normalized"], "quarantined": counts["quarantined"],
            "accepted": counts["normalized"],
            "parsed": stage_summary["parsed"],
            "mapped": stage_summary["mapped"],
            "semantically_validated": stage_summary["semantically_validated"],
            "parsed_unmapped": stage_summary["parsed_unmapped"],
            "semantically_normalized": stage_summary["semantically_validated"],
            "processing_stage_counts": stage_summary,
            "processing_state_counts": terminal_state_summary,
            "formats": dict(formats),
            "parsers": dict(parsers),
            "quality_statuses": dict(quality_statuses),
            "common_field_counts": dict(field_counts),
            "quarantine_reasons": reasons.most_common(5),
            "retention_deleted": retention_deleted or {"files": 0, "bytes": 0},
            "seconds": round(seconds, 2), "lines_per_second": round(done / seconds) if seconds else 0}
    if manifest_path:
        finish_manifest(manifest_path, summary)
    if metrics_dir:
        write_metrics(metrics_dir, summary, run_id)
    return summary


def ingest_file(
    path,
    source_name: str | None = None,
    max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
    deduplicate: bool = False,
    checkpoint_path: str | Path | None = None,
    dedup_index_path: str | Path | None = None,
    output_max_records: int | None = None,
    output_max_bytes: int | None = None,
    manifest_dir: str | Path | None = None,
    metrics_dir: str | Path | None = None,
    partition_output: bool = False,
    retention_days: int | None = None,
    min_free_bytes: int | None = None,
) -> dict:
    """Run ingestion and finalize a manifest for both success and failure."""
    input_path = Path(path)
    source = source_name or input_path.stem
    checkpoint = Path(checkpoint_path) if checkpoint_path else None
    manifest_path = None
    run_id = None
    if manifest_dir:
        run_id, manifest_path = start_manifest(manifest_dir, source, input_path)
    elif metrics_dir:
        run_id = str(uuid.uuid4())
    try:
        if min_free_bytes is not None:
            ensure_free_space(input_path, min_free_bytes)
        retention_deleted = {"files": 0, "bytes": 0}
        if retention_days is not None:
            artifact_dirs = [
                events_writer.EVENTS_DIR,
                quarantine_writer.QUARANTINE_DIR,
                manifest_dir or Path("data/runs"),
            ]
            if metrics_dir:
                artifact_dirs.append(metrics_dir)
            if checkpoint:
                artifact_dirs.append(checkpoint.parent)
            retention_deleted = remove_expired_files(
                artifact_dirs,
                retention_days,
                exclude=[checkpoint] if checkpoint else None,
            )
        return _ingest_file(
            input_path,
            source,
            max_line_length,
            deduplicate,
            checkpoint,
            dedup_index_path,
            output_max_records,
            output_max_bytes,
            manifest_dir,
            run_id,
            manifest_path,
            metrics_dir,
            partition_output,
            retention_deleted,
        )
    except KeyboardInterrupt as error:
        if manifest_path:
            fail_manifest(
                manifest_path, input_path, source, "interrupted", str(error) or "Interrupted",
                checkpoint,
            )
        if metrics_dir:
            write_metrics(
                metrics_dir,
                {"file": str(input_path), "source": source, "run_id": run_id},
                run_id,
                "interrupted",
                str(error) or "Interrupted",
            )
        raise
    except Exception as error:
        if manifest_path:
            fail_manifest(manifest_path, input_path, source, "failed", str(error), checkpoint)
        if metrics_dir:
            write_metrics(
                metrics_dir,
                {"file": str(input_path), "source": source, "run_id": run_id},
                run_id,
                "failed",
                str(error),
            )
        raise


def _checkpoint_for_file(checkpoint_path: str | Path | None, input_path: Path, multiple: bool) -> Path | None:
    if not checkpoint_path:
        return None
    configured = Path(checkpoint_path)
    if not multiple:
        return configured
    base = configured.parent if configured.suffix.lower() == ".json" else configured
    return base / f"{input_path.name}.json"


class _NullContext:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


def ingest_path(
    path,
    source_name: str | None = None,
    max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
    deduplicate: bool = False,
    checkpoint_path: str | Path | None = None,
    dedup_index_path: str | Path | None = None,
    output_max_records: int | None = None,
    output_max_bytes: int | None = None,
    manifest_dir: str | Path | None = None,
    metrics_dir: str | Path | None = None,
    partition_output: bool = False,
    retention_days: int | None = None,
    min_free_bytes: int | None = None,
) -> list[dict]:
    """A file, or every .log/.txt file in a folder (each file's name is its source name unless one is given)."""
    path = Path(path)
    if is_link_or_junction(path):
        raise ValueError("Input path must not be a symbolic link or junction")
    if path.is_dir():
        input_root = path.resolve(strict=True)
        files = []
        for candidate in sorted(path.iterdir()):
            if candidate.suffix.lower() not in LOG_SUFFIXES:
                continue
            if is_link_or_junction(candidate):
                raise ValueError("Input directory contains a symbolic link or junction")
            if candidate.is_file():
                if candidate.resolve(strict=True).parent != input_root:
                    raise ValueError("Input file resolves outside the selected input directory")
                files.append(candidate)
        if not files:
            raise FileNotFoundError(f"No .log or .txt files in {path}")
        return [
            ingest_file(
                p, source_name, max_line_length, deduplicate,
                _checkpoint_for_file(checkpoint_path, p, True),
                dedup_index_path, output_max_records, output_max_bytes, manifest_dir,
                metrics_dir,
                partition_output,
                retention_days,
                min_free_bytes,
            )
            for p in files
        ]
    return [ingest_file(
        path, source_name, max_line_length, deduplicate, checkpoint_path,
        dedup_index_path, output_max_records, output_max_bytes, manifest_dir,
        metrics_dir,
        partition_output,
        retention_days,
        min_free_bytes,
    )]


def print_summary(s: dict) -> None:
    print(f"\n{s['file']}")
    print(f"  source:       {s['source']}")
    print(f"  profile:      {s['profile']}")
    print(f"  lines:        {s['lines']}  (blank lines skipped: {s['blank']})")
    print(f"  duplicates:   {s['duplicates']}")
    print(f"  accepted:     {s['accepted']}")
    print(f"  parsed:       {s['parsed']}")
    print(f"  mapped:       {s['mapped']}")
    print(f"  semantic:     {s['semantically_validated']} validated")
    print(f"  unmapped:     {s['parsed_unmapped']} parsed but unmapped")
    print(f"  quarantined:  {s['quarantined']}")
    print(f"  states:       {s['processing_state_counts']}")
    print(f"  formats:      {s['formats']}")
    if s.get("parsers"):
        print(f"  parsers:      {s['parsers']}")
    if s.get("quality_statuses"):
        print(f"  quality:      {s['quality_statuses']}")
    if s.get("common_field_counts"):
        print(f"  common fields:{s['common_field_counts']}")
    for reason, n in s["quarantine_reasons"]:
        print(f"    {n} x {reason}")
    print(f"  speed:        {s['lines_per_second']} lines/second ({s['seconds']} s)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Send a log file or folder through the pipeline.")
    ap.add_argument("--path", required=True, help="a log file, or a folder of .log/.txt/.gz files")
    ap.add_argument("--source", help="source name (default: the file name without its extension)")
    ap.add_argument("--max-line-length", type=int, default=DEFAULT_MAX_LINE_LENGTH)
    ap.add_argument("--deduplicate", action="store_true")
    ap.add_argument("--checkpoint", help="checkpoint file for resumable ingestion")
    ap.add_argument("--dedup-index", help="persistent SQLite index for duplicate detection")
    ap.add_argument("--output-max-records", type=int)
    ap.add_argument("--output-max-bytes", type=int)
    ap.add_argument("--manifest-dir", default="data/runs")
    ap.add_argument("--metrics-dir", help="write machine-readable JSON metrics to this directory")
    ap.add_argument(
        "--partition-output",
        action="store_true",
        help="write events under source=<name>/date=<UTC-date> directories",
    )
    ap.add_argument("--retention-days", type=int, help="delete artifact files older than this many days")
    ap.add_argument(
        "--min-free-bytes",
        type=int,
        help="fail before processing if the input filesystem has less free space",
    )
    args = ap.parse_args()
    try:
        for summary in ingest_path(
            args.path,
            args.source,
            args.max_line_length,
            args.deduplicate,
            args.checkpoint,
            args.dedup_index,
            args.output_max_records,
            args.output_max_bytes,
            args.manifest_dir,
            args.metrics_dir,
            args.partition_output,
            args.retention_days,
            args.min_free_bytes,
        ):
            print_summary(summary)
    except FileNotFoundError as e:
        sys.exit(str(e))
