"""Offline inventory of local AI model-weight artifacts.

This is an inventory primitive, not a provenance or malware verdict. It hashes
recognized local files only; it never opens model formats, deserializes weights,
contacts a registry, or claims that a file is an executable model.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

SCHEMA = "mizan.ai-assets.v1"
SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", "node_modules",
    ".mypy_cache", ".pytest_cache", "dist", "build",
}
ASSET_FORMATS = {
    ".safetensors": "safetensors",
    ".gguf": "gguf",
    ".ggml": "ggml",
    ".onnx": "onnx",
    ".pt": "pytorch-checkpoint",
    ".pth": "pytorch-checkpoint",
    ".ckpt": "checkpoint",
    ".h5": "hdf5",
    ".hdf5": "hdf5",
    ".pb": "protobuf-model",
    ".tflite": "tflite",
    ".mlmodel": "coreml-model",
    ".engine": "tensorrt-engine",
    ".plan": "tensorrt-plan",
}
_CHUNK_SIZE = 1024 * 1024


def _sha256_file(path: Path, *, max_bytes: int) -> tuple[str, int, int, int]:
    """Hash a regular file without following symlinks or exceeding max_bytes."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise OSError("not a regular file")
        if before.st_size > max_bytes:
            raise OSError("file exceeds byte budget at open")
        digest = hashlib.sha256()
        bytes_read = 0
        while True:
            # Read at most one byte beyond the remaining budget so a concurrent
            # file growth cannot bypass the pre-scan stat-based size checks.
            chunk = os.read(fd, min(_CHUNK_SIZE, max_bytes - bytes_read + 1))
            if not chunk:
                break
            bytes_read += len(chunk)
            if bytes_read > max_bytes:
                raise OSError("file exceeded byte budget while hashing")
            digest.update(chunk)
        after = os.fstat(fd)
        if (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        ) != (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        ):
            raise OSError("file changed while hashing")
        if after.st_size != bytes_read or after.st_size > max_bytes:
            raise OSError("file size changed or exceeded byte budget while hashing")
        return digest.hexdigest(), after.st_size, after.st_mtime_ns, after.st_ino
    finally:
        os.close(fd)


def inventory_ai_assets(directory=".", *, max_files=10000,
                        max_file_bytes=2 * 1024**3,
                        max_total_bytes=4 * 1024**3,
                        max_entries=100000) -> dict:
    """Return a bounded, read-only inventory of local model files."""
    root = Path(directory).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"invalid repository directory: {root}")
    for name, limit in (
        ("max_files", max_files),
        ("max_file_bytes", max_file_bytes),
        ("max_total_bytes", max_total_bytes),
        ("max_entries", max_entries),
    ):
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError(f"{name} must be a positive integer")

    assets = []
    files_seen = 0
    entries_visited = 0
    bytes_hashed = 0
    partial_reasons = set()
    read_errors = []
    pending_dirs = [root]
    stop = False

    while pending_dirs and not stop:
        current = pending_dirs.pop()
        child_dirs = []
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    if entries_visited >= max_entries:
                        partial_reasons.add("traversal_entry_limit")
                        stop = True
                        break
                    entries_visited += 1
                    path = Path(entry.path)
                    try:
                        if entry.is_symlink():
                            asset_format = ASSET_FORMATS.get(path.suffix.lower())
                            if asset_format is not None:
                                files_seen += 1
                                if len(assets) >= max_files:
                                    partial_reasons.add("file_count_limit")
                                    stop = True
                                    break
                                assets.append({
                                    "path": path.relative_to(root).as_posix(),
                                    "format": asset_format,
                                    "status": "skipped_symlink",
                                })
                                partial_reasons.add("symlink_asset")
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name not in SKIP_DIRS:
                                child_dirs.append(path)
                            continue
                        asset_format = ASSET_FORMATS.get(path.suffix.lower())
                        if asset_format is None:
                            continue
                        files_seen += 1
                        if len(assets) >= max_files:
                            partial_reasons.add("file_count_limit")
                            stop = True
                            break
                        info = path.stat(follow_symlinks=False)
                        if not stat.S_ISREG(info.st_mode):
                            raise OSError("not a regular file")
                        rel = path.relative_to(root).as_posix()
                        if info.st_size > max_file_bytes:
                            assets.append({
                                "path": rel, "format": asset_format,
                                "size_bytes": info.st_size,
                                "status": "skipped_file_size_limit",
                            })
                            partial_reasons.add("file_size_limit")
                            continue
                        if bytes_hashed + info.st_size > max_total_bytes:
                            assets.append({
                                "path": rel, "format": asset_format,
                                "size_bytes": info.st_size,
                                "status": "skipped_total_hash_budget",
                            })
                            partial_reasons.add("total_hash_budget")
                            continue
                        digest, size, mtime_ns, inode = _sha256_file(
                            path, max_bytes=min(max_file_bytes, max_total_bytes - bytes_hashed)
                        )
                        bytes_hashed += size
                        assets.append({
                            "path": rel,
                            "format": asset_format,
                            "size_bytes": size,
                            "sha256": digest,
                            "status": "hashed",
                            "evidence": "local-file-content-sha256",
                            "provenance_status": "not-collected",
                        })
                    except OSError as exc:
                        if ASSET_FORMATS.get(path.suffix.lower()) is not None:
                            assets.append({
                                "path": path.relative_to(root).as_posix(),
                                "format": ASSET_FORMATS[path.suffix.lower()],
                                "status": "read_error",
                                "error_type": type(exc).__name__,
                            })
                            partial_reasons.add("read_error")
        except OSError as exc:
            partial_reasons.add("directory_read_error")
            read_errors.append({
                "path": str(current),
                "error_type": type(exc).__name__,
            })
        pending_dirs.extend(reversed(child_dirs))

    assets.sort(key=lambda item: item["path"])
    return {
        "schema": SCHEMA,
        "scan_state": "partial" if partial_reasons else "complete",
        "root": str(root),
        "assets_count": len(assets),
        "hashed_count": sum(item["status"] == "hashed" for item in assets),
        "bytes_hashed": bytes_hashed,
        "files_seen": files_seen,
        "entries_visited": entries_visited,
        "max_entries": max_entries,
        "partial_reasons": sorted(partial_reasons),
        "read_errors": sorted(
            read_errors, key=lambda item: (item["path"], item["error_type"])
        ),
        "assets": assets,
        "limitations": [
            "A recognized extension is a candidate asset, not proof of model semantics.",
            "A SHA-256 digest proves local byte identity only, not publisher identity or safety.",
            "Remote origin, signatures, model cards, licenses, and registry revisions are not inferred.",
            "No model is loaded, deserialized, executed, or uploaded; no network is used.",
            "Generic .bin files are intentionally excluded because their meaning is ambiguous.",
            "Filesystem traversal is capped by max_entries; reaching the cap produces a partial inventory.",
            "When the traversal cap is reached, the selected partial subset follows filesystem enumeration order.",
        ],
        "execution_performed": False,
        "network_accessed": False,
        "file_contents_uploaded": False,
    }


def run_cli(path=".", out=None, bom_out=None, manifest=None, trusted_key=None) -> int:
    if manifest and not bom_out:
        print("--manifest requires --bom", file=__import__("sys").stderr)
        return 2
    if trusted_key and (not manifest or not bom_out):
        print("--trusted-key requires both --manifest and --bom",
              file=__import__("sys").stderr)
        return 2
    try:
        report = inventory_ai_assets(path)
        if bom_out:
            from .ai_bom import write_ai_bom
            write_ai_bom(report, bom_out, manifest_path=manifest,
                         trusted_key_path=trusted_key)
    except (OSError, ValueError) as exc:
        print(json.dumps({"schema": SCHEMA, "scan_state": "incomplete",
                          "error": str(exc)}, ensure_ascii=False))
        return 2
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    try:
        if out:
            Path(out).write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
    except OSError as exc:
        print(json.dumps({
            "schema": SCHEMA,
            "scan_state": "incomplete",
            "error": f"unable to write inventory output: {exc}",
        }, ensure_ascii=False), file=sys.stderr)
        return 2
    return 0 if report["scan_state"] == "complete" else 2


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Inventory local AI model assets without loading them.")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--output", default=None, help="write the local asset inventory JSON")
    parser.add_argument("--bom", default=None, help="write a CycloneDX 1.6 AI/ML BOM")
    parser.add_argument("--manifest", default=None,
                        help="operator-supplied model grouping/provenance claims JSON")
    parser.add_argument("--trusted-key", default=None,
                        help="operator-pinned PEM Ed25519 public key for offline manifest verification")
    args = parser.parse_args(argv)
    return run_cli(args.path, out=args.output, bom_out=args.bom,
                   manifest=args.manifest, trusted_key=args.trusted_key)


if __name__ == "__main__":
    raise SystemExit(main())
