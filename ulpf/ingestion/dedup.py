"""Optional persistent source-scoped duplicate tracking."""
import hashlib
import sqlite3
from pathlib import Path

from ulpf.file_security import prepare_private_sqlite_file


class DedupIndex:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.connection: sqlite3.Connection | None = None

    def __enter__(self) -> "DedupIndex":
        prepare_private_sqlite_file(self.path)
        self.connection = sqlite3.connect(self.path)
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS seen (source TEXT NOT NULL, digest TEXT NOT NULL, "
            "PRIMARY KEY (source, digest))"
        )
        return self

    def seen_or_add(self, source: str, payload: str) -> bool:
        if self.connection is None:
            raise RuntimeError("DedupIndex must be used inside a context manager")
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        cursor = self.connection.execute(
            "INSERT OR IGNORE INTO seen (source, digest) VALUES (?, ?)",
            (source, digest),
        )
        self.connection.commit()
        return cursor.rowcount == 0

    def contains(self, source: str, payload: str) -> bool:
        if self.connection is None:
            raise RuntimeError("DedupIndex must be used inside a context manager")
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        return self.connection.execute(
            "SELECT 1 FROM seen WHERE source = ? AND digest = ?",
            (source, digest),
        ).fetchone() is not None

    def add(self, source: str, payload: str) -> None:
        if self.connection is None:
            raise RuntimeError("DedupIndex must be used inside a context manager")
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        self.connection.execute(
            "INSERT OR IGNORE INTO seen (source, digest) VALUES (?, ?)",
            (source, digest),
        )
        self.connection.commit()

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if self.connection is not None:
            self.connection.close()
            self.connection = None
