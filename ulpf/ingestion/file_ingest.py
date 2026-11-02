"""
File ingestion: send every line of a log file (or every .log/.txt file in a folder)
through the pipeline.

For a source whose logs are in an unknown format, it first learns how to read that source
from the first 200 lines (see ulpf/parsers/unknown_profile.py), then processes the whole file.
Each line is saved to Bronze before anything else happens to it.

Notes:
- Bronze is append-only, so ingesting the same file twice stores its lines twice.
- Bytes that are not valid UTF-8 are replaced; Bronze keeps the decoded text.
- One line = one event. Multi-line events (such as stack traces) are not joined.

Run:  uv run python -m ulpf.ingestion.file_ingest --path <file or folder> [--source <name>]
"""
import argparse
import sys
import time
from collections import Counter
from itertools import islice
from pathlib import Path

from ulpf.classifier.format_detector import classify
from ulpf.orchestrator.pipeline import process_line
from ulpf.orchestrator.sources import get_source_config
from ulpf.parsers.unknown_profile import SAMPLE_LINES, get_profile, learn_profile

LOG_SUFFIXES = {".log", ".txt"}   # which files a folder run picks up
PROGRESS_EVERY = 1000


def _read_lines(path: Path):
    """Yield lines one at a time, so a big file never has to fit in memory."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            yield line.rstrip("\r\n")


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


def ingest_file(path, source_name: str | None = None) -> dict:
    """Run every line of one file through the pipeline and return a summary."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    source = source_name or path.stem

    # Look at the first lines before processing, to learn the source's profile if needed
    sample = list(islice((x for x in _read_lines(path) if x.strip()), SAMPLE_LINES))
    profile_note = _prepare_profile(source, sample)

    counts, formats, reasons = Counter(), Counter(), Counter()
    start = time.perf_counter()
    for line in _read_lines(path):
        if not line.strip():
            counts["blank"] += 1
            continue
        result = process_line(line, source)   # saves to Bronze first, then processes
        counts[result["status"]] += 1
        formats[result["format"]] += 1
        if result["status"] == "quarantined":
            reasons[f"{result['stage']}: {result['reason'][:60]}"] += 1
        done = counts["normalized"] + counts["quarantined"]
        if done % PROGRESS_EVERY == 0:
            print(f"  ... {done} lines", flush=True)
    seconds = time.perf_counter() - start

    done = counts["normalized"] + counts["quarantined"]
    return {"file": str(path), "source": source, "profile": profile_note,
            "lines": done, "blank": counts["blank"],
            "normalized": counts["normalized"], "quarantined": counts["quarantined"],
            "formats": dict(formats), "quarantine_reasons": reasons.most_common(5),
            "seconds": round(seconds, 2), "lines_per_second": round(done / seconds) if seconds else 0}


def ingest_path(path, source_name: str | None = None) -> list[dict]:
    """A file, or every .log/.txt file in a folder (each file's name is its source name unless one is given)."""
    path = Path(path)
    if path.is_dir():
        files = [p for p in sorted(path.iterdir()) if p.is_file() and p.suffix.lower() in LOG_SUFFIXES]
        if not files:
            raise FileNotFoundError(f"No .log or .txt files in {path}")
        return [ingest_file(p, source_name) for p in files]
    return [ingest_file(path, source_name)]


def print_summary(s: dict) -> None:
    print(f"\n{s['file']}")
    print(f"  source:       {s['source']}")
    print(f"  profile:      {s['profile']}")
    print(f"  lines:        {s['lines']}  (blank lines skipped: {s['blank']})")
    print(f"  normalized:   {s['normalized']}")
    print(f"  quarantined:  {s['quarantined']}")
    print(f"  formats:      {s['formats']}")
    for reason, n in s["quarantine_reasons"]:
        print(f"    {n} x {reason}")
    print(f"  speed:        {s['lines_per_second']} lines/second ({s['seconds']} s)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Send a log file or folder through the pipeline.")
    ap.add_argument("--path", required=True, help="a log file, or a folder of .log/.txt files")
    ap.add_argument("--source", help="source name (default: the file name without its extension)")
    args = ap.parse_args()
    try:
        for summary in ingest_path(args.path, args.source):
            print_summary(summary)
    except FileNotFoundError as e:
        sys.exit(str(e))
