"""Bounded text input helpers for plain and gzip-compressed log files."""
from dataclasses import dataclass
import gzip
import io
from pathlib import Path

from ulpf.file_security import open_input_file


DEFAULT_MAX_LINE_LENGTH = 16 * 1024 * 1024


@dataclass(frozen=True)
class InputLine:
    payload: str
    error: str | None = None


def iter_log_lines(path: Path, max_line_length: int = DEFAULT_MAX_LINE_LENGTH):
    """Yield lines while bounding memory used for any one input record."""
    if max_line_length < 1:
        raise ValueError("max_line_length must be positive")
    with open_input_file(path) as raw_handle:
        stream = (
            gzip.GzipFile(fileobj=raw_handle, mode="rb")
            if path.suffix.lower() == ".gz"
            else raw_handle
        )
        with io.TextIOWrapper(
            stream,
            encoding="utf-8",
            errors="replace",
            newline="",
        ) as handle:
            read_size = max_line_length + 2
            while raw_line := handle.readline(read_size):
                complete = raw_line.endswith("\n")
                line = raw_line.rstrip("\r\n")
                oversized = len(line) > max_line_length
                if not complete and len(raw_line) == read_size:
                    oversized = True
                    while raw_line and not raw_line.endswith("\n"):
                        raw_line = handle.readline(read_size)
                if not oversized:
                    yield InputLine(line)
                    continue
                yield InputLine(
                    line[:max_line_length],
                    f"Input line exceeds maximum length of {max_line_length} characters",
                )
