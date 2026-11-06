"""Atomic checkpoint persistence for resumable file ingestion."""
import json
import os
from pathlib import Path


def load_checkpoint(path: Path, input_path: Path, source_name: str) -> int:
    if not path.exists():
        return 0
    with open(path, encoding="utf-8") as handle:
        checkpoint = json.load(handle)
    stat = input_path.stat()
    if (
        checkpoint.get("path") != str(input_path.resolve())
        or checkpoint.get("source") != source_name
        or checkpoint.get("size") != stat.st_size
        or checkpoint.get("mtime_ns") != stat.st_mtime_ns
    ):
        raise ValueError(f"Checkpoint does not match input file: {path}")
    return max(0, int(checkpoint.get("next_line", 0)))


def save_checkpoint(path: Path, input_path: Path, source_name: str, next_line: int) -> None:
    stat = input_path.stat()
    record = {
        "path": str(input_path.resolve()),
        "source": source_name,
        "size": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
        "next_line": next_line,
    }
    temporary = path.with_suffix(path.suffix + ".tmp")
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(record, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
