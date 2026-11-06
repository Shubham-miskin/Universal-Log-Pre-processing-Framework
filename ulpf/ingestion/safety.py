"""Opt-in disk checks and age-based cleanup for ULPF artifacts."""
import shutil
import time
from pathlib import Path


def ensure_free_space(path: str | Path, minimum_bytes: int) -> int:
    """Raise when the filesystem containing *path* has insufficient free space."""
    if minimum_bytes < 0:
        raise ValueError("minimum free space must not be negative")
    target = Path(path)
    usage = shutil.disk_usage(target if target.exists() else target.parent)
    if usage.free < minimum_bytes:
        raise OSError(
            f"Insufficient free disk space: {usage.free} bytes available, "
            f"{minimum_bytes} required"
        )
    return usage.free


def remove_expired_files(
    directories: list[str | Path],
    retention_days: int,
    now: float | None = None,
    exclude: list[str | Path] | None = None,
) -> dict[str, int]:
    """Remove old files below explicitly supplied artifact directories."""
    if retention_days < 1:
        raise ValueError("retention_days must be positive")
    cutoff = (time.time() if now is None else now) - retention_days * 86400
    excluded = {Path(path).resolve() for path in (exclude or [])}
    deleted_files = 0
    deleted_bytes = 0
    for directory in directories:
        root = Path(directory)
        if not root.is_dir():
            continue
        for candidate in root.rglob("*"):
            if not candidate.is_file() or candidate.is_symlink():
                continue
            if candidate.resolve() in excluded:
                continue
            if candidate.stat().st_mtime < cutoff:
                size = candidate.stat().st_size
                candidate.unlink()
                deleted_files += 1
                deleted_bytes += size
    return {"files": deleted_files, "bytes": deleted_bytes}
