"""Single output writer for lossless, normalized, enriched events."""
import json
from datetime import datetime, timezone
from pathlib import Path

from ulpf.file_security import ensure_private_directory, open_private_file

EVENTS_DIR = Path("data/events")
ensure_private_directory(EVENTS_DIR)


class EventWriter:
    """Buffered writer for one ingestion run."""

    def __init__(
        self,
        directory: Path | None = None,
        max_records: int | None = None,
        max_bytes: int | None = None,
    ):
        if max_records is not None and max_records < 1:
            raise ValueError("max_records must be positive")
        if max_bytes is not None and max_bytes < 1:
            raise ValueError("max_bytes must be positive")
        self.directory = directory or EVENTS_DIR
        self.max_records = max_records
        self.max_bytes = max_bytes
        ensure_private_directory(self.directory)
        self._handle = None
        self._day_file = None
        self._records = 0
        self._bytes = 0
        self._part = 0
        self.files: list[Path] = []

    def __enter__(self) -> "EventWriter":
        self._open_next_file()
        return self

    def write(self, record: dict) -> None:
        if self._handle is None:
            raise RuntimeError("EventWriter must be used inside a context manager")
        payload = json.dumps(record) + "\n"
        payload_bytes = len(payload.encode("utf-8"))
        if (
            self._records
            and ((self.max_records and self._records >= self.max_records)
                 or (self.max_bytes and self._bytes + payload_bytes > self.max_bytes))
        ):
            self._open_next_file()
        self._handle.write(payload)
        self._records += 1
        self._bytes += payload_bytes

    def _open_next_file(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._part += 1
        date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        rotating = self.max_records is not None or self.max_bytes is not None
        if rotating:
            while True:
                self._day_file = self.directory / f"{date}.{self._part:05d}.jsonl"
                try:
                    self._handle = open_private_file(self._day_file, exclusive=True)
                    break
                except FileExistsError:
                    self._part += 1
        else:
            self._day_file = self.directory / f"{date}.jsonl"
            self._handle = open_private_file(self._day_file, append=True)
        self.files.append(self._day_file)
        self._records = 0
        self._bytes = self._day_file.stat().st_size

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None
        self._part = 0


def write_event(record: dict) -> None:
    """Append one final event record to today's JSONL file."""
    day_file = EVENTS_DIR / f"{datetime.now(timezone.utc):%Y-%m-%d}.jsonl"
    with open_private_file(day_file, append=True) as f:
        f.write(json.dumps(record) + "\n")
