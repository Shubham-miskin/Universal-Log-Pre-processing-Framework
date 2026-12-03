"""Safe filesystem operations for sensitive ULPF records and artifacts."""
import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import TextIO
from uuid import uuid4


def is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction and is_junction())


def ensure_private_directory(directory: str | Path) -> Path:
    """Create missing directory components with owner-only permissions."""
    absolute = Path(os.path.abspath(directory))
    current = Path(absolute.anchor)
    for component in absolute.parts[1:]:
        current = current / component
        created = False
        try:
            current.mkdir(mode=0o700)
            created = True
        except FileExistsError:
            pass
        if is_link_or_junction(current):
            raise OSError("Refusing symbolic-link or junction directory")
        if not current.is_dir():
            raise NotADirectoryError("Output path component is not a directory")
        if created and os.name == "posix":
            os.chmod(current, 0o700)
    return absolute


def open_private_file(
    path: str | Path,
    *,
    append: bool = False,
    exclusive: bool = False,
) -> TextIO:
    """Open a regular output file without following symlinks and restrict access."""
    output = Path(path)
    ensure_private_directory(output.parent)
    if is_link_or_junction(output):
        raise OSError("Refusing symbolic-link or junction output file")

    flags = os.O_WRONLY | os.O_CREAT
    if append:
        flags |= os.O_APPEND
    if exclusive:
        flags |= os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(output, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("Output path is not a regular file")
        if os.name == "posix":
            os.fchmod(descriptor, 0o600)
        return os.fdopen(descriptor, "w", encoding="utf-8")
    except Exception:
        os.close(descriptor)
        raise


def open_input_file(path: str | Path):
    """Open a regular input file without following a final-component symlink."""
    source = Path(path)
    if is_link_or_junction(source):
        raise OSError("Refusing symbolic-link or junction input file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(source, flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("Input path is not a regular file")
        return os.fdopen(descriptor, "rb")
    except Exception:
        os.close(descriptor)
        raise


def atomic_write_private(path: str | Path, write: Callable[[TextIO], None]) -> Path:
    """Atomically replace a metadata file using a private, unique temporary file."""
    destination = Path(path)
    parent = ensure_private_directory(destination.parent)
    if is_link_or_junction(destination):
        raise OSError("Refusing symbolic-link or junction output file")
    temporary = parent / f".{destination.name}.{uuid4().hex}.tmp"
    try:
        with open_private_file(temporary, exclusive=True) as handle:
            write(handle)
            handle.flush()
            os.fsync(handle.fileno())
        if is_link_or_junction(destination):
            raise OSError("Refusing symbolic-link or junction output file")
        os.replace(temporary, destination)
        return destination
    finally:
        if temporary.exists():
            temporary.unlink()


def prepare_private_sqlite_file(path: str | Path) -> Path:
    """Create or restrict a SQLite database file before SQLite opens it."""
    database = Path(path)
    ensure_private_directory(database.parent)
    if is_link_or_junction(database):
        raise OSError("Refusing symbolic-link or junction database file")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(database, flags | os.O_EXCL, 0o600)
    except FileExistsError:
        descriptor = os.open(database, flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("Database path is not a regular file")
        if os.name == "posix":
            os.fchmod(descriptor, 0o600)
    finally:
        os.close(descriptor)
    return database
