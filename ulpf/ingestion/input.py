"""Bounded text input helpers for plain and gzip-compressed log files."""
from dataclasses import dataclass
import gzip
from pathlib import Path


DEFAULT_MAX_LINE_LENGTH = 16 * 1024 * 1024


@dataclass(frozen=True)
class InputLine:
    payload: str
    error: str | None = None


def iter_log_lines(path: Path, max_line_length: int = DEFAULT_MAX_LINE_LENGTH):
    """Yield lines while bounding memory used for any one input record."""
    if max_line_length < 1:
        raise ValueError("max_line_length must be positive")
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace", newline="") as handle:
        for raw_line in handle:
            line = raw_line.rstrip("\r\n")
            if len(line) <= max_line_length:
                yield InputLine(line)
                continue
            yield InputLine(
                line[:max_line_length],
                f"Input line exceeds maximum length of {max_line_length} characters",
            )
