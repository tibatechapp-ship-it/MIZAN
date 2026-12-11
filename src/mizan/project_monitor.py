"""Bounded, read-only collection for scheduled project intelligence snapshots."""
from __future__ import annotations

import os
import stat
from pathlib import Path, PurePosixPath


_EXCLUDED_DIRS = {
    ".git", ".venv", "venv", "node_modules", "build", "dist",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", ".nox",
}


def _read_regular_file(root: Path, relative: str, max_bytes: int) -> tuple[bytes | None, str | None]:
    """Read beneath a root dirfd; reject symlinks in every path component."""
    if os.open not in getattr(os, "supports_dir_fd", set()):
        return None, "secure_dirfd_unavailable"
    flags = os.O_RDONLY
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    if not directory_flag or not nofollow_flag:
        return None, "secure_nofollow_unavailable"
    root_fd = None
    parent_fd = None
    file_fd = None
    try:
        root_fd = os.open(root, flags | directory_flag | nofollow_flag)
        parent_fd = os.dup(root_fd)
        parts = PurePosixPath(relative).parts
        if not parts or any(part in {"", ".", ".."} for part in parts):
            return None, "noncanonical_path"
        for part in parts[:-1]:
            next_fd = os.open(
                part, flags | directory_flag | nofollow_flag,
                dir_fd=parent_fd,
            )
            os.close(parent_fd)
            parent_fd = next_fd
        file_fd = os.open(parts[-1], flags | nofollow_flag, dir_fd=parent_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode):
            return None, "not_regular_file"
        if before.st_size > max_bytes:
            return None, "file_size_limit"
        chunks = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                return None, "file_size_limit"
        after = os.fstat(file_fd)
        current = os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
        if (
            (before.st_dev, before.st_ino, before.st_size,
             before.st_mtime_ns, before.st_ctime_ns)
            !=
            (after.st_dev, after.st_ino, after.st_size,
             after.st_mtime_ns, after.st_ctime_ns)
        ):
            return None, "file_changed_during_read"
        if (
            stat.S_ISLNK(current.st_mode)
            or (current.st_dev, current.st_ino) != (after.st_dev, after.st_ino)
        ):
            return None, "path_replaced_during_read"
        return b"".join(chunks), None
    except (OSError, ValueError):
        return None, "read_error"
    finally:
        for descriptor in (file_fd, parent_fd, root_fd):
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass


def collect_python_sources(
    root: str | Path,
    *,
    max_files: int = 5000,
    max_file_bytes: int = 1_048_576,
    max_total_bytes: int = 20_971_520,
) -> tuple[dict[str, str], dict]:
    """Collect Python source with deterministic ordering and strict resource bounds."""
    root_path = Path(root).expanduser().resolve()
    if not root_path.is_dir():
        raise ValueError("root must be an existing directory")
    for name, value in (
        ("max_files", max_files),
        ("max_file_bytes", max_file_bytes),
        ("max_total_bytes", max_total_bytes),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must be a positive integer")

    sources = {}
    diagnostics = []
    considered = 0
    skipped = 0
    total_bytes = 0
    stop = False
    for current, dirs, files in os.walk(root_path, topdown=True, followlinks=False):
        current_path = Path(current)
        dirs[:] = sorted(
            name for name in dirs
            if name not in _EXCLUDED_DIRS
            and not (current_path / name).is_symlink()
        )
        for name in sorted(files):
            if not name.endswith((".py", ".pyi")):
                continue
            considered += 1
            file_path = current_path / name
            try:
                relative = file_path.relative_to(root_path).as_posix()
                pure = PurePosixPath(relative)
                if pure.is_absolute() or any(part in {"", ".", ".."} for part in relative.split("/")):
                    raise ValueError("non-canonical relative path")
            except (ValueError, OSError):
                skipped += 1
                diagnostics.append({
                    "code": "source_path_rejected",
                    "path": str(file_path),
                    "message": "Source path could not be canonicalized safely.",
                })
                continue
            if len(sources) >= max_files:
                skipped += 1
                diagnostics.append({
                    "code": "file_count_limit",
                    "path": relative,
                    "message": "Maximum number of source files reached; remaining files are not assessed.",
                })
                stop = True
                break
            remaining = max_total_bytes - total_bytes
            if remaining <= 0:
                skipped += 1
                diagnostics.append({
                    "code": "total_byte_limit",
                    "path": relative,
                    "message": "Total source byte budget exhausted; file is not assessed.",
                })
                stop = True
                break
            raw, error = _read_regular_file(root_path, relative, min(max_file_bytes, remaining))
            if error is not None:
                skipped += 1
                diagnostics.append({
                    "code": error,
                    "path": relative,
                    "message": "Source file was skipped by the bounded read policy.",
                })
                continue
            try:
                decoded = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                skipped += 1
                diagnostics.append({
                    "code": "source_not_utf8",
                    "path": relative,
                    "message": "Source file is not valid UTF-8 and was not parsed.",
                })
                continue
            sources[relative] = decoded
            total_bytes += len(raw)
        if stop:
            break

    return sources, {
        "files_considered": considered,
        "files_assessed": len(sources),
        "files_skipped": skipped,
        "bytes_assessed": total_bytes,
        "max_files": max_files,
        "max_file_bytes": max_file_bytes,
        "max_total_bytes": max_total_bytes,
        "diagnostics": diagnostics,
        "execution_performed": False,
    }
