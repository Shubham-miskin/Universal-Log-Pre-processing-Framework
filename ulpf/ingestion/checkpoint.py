"""Atomic checkpoint persistence for resumable file ingestion."""
import io
import json
from pathlib import Path

from ulpf.file_security import (
    atomic_write_private,
    is_link_or_junction,
    open_input_file,
)


def load_checkpoint(path: Path, input_path: Path, source_name: str) -> int:
    if is_link_or_junction(path):
        raise OSError("Refusing symbolic-link or junction checkpoint")
    if not path.exists():
        return 0
    with open_input_file(path) as raw_handle:
        with io.TextIOWrapper(raw_handle, encoding="utf-8") as handle:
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
    atomic_write_private(path, lambda handle: json.dump(record, handle))
