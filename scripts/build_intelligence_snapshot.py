#!/usr/bin/env python3
"""Build a bounded read-only MIZAN intelligence snapshot."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from mizan.scheduled_intelligence import build_scheduled_snapshot, write_scheduled_snapshot


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="repository root to inventory")
    parser.add_argument("--output", required=True, help="JSON report output path")
    parser.add_argument("--engine-revision", required=True, help="full immutable 40-character commit SHA")
    parser.add_argument("--max-files", type=int, default=5000)
    parser.add_argument("--max-file-bytes", type=int, default=1_048_576)
    parser.add_argument("--max-total-bytes", type=int, default=20_971_520)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.engine_revision):
        parser.error("--engine-revision must be a full lowercase 40-character commit SHA")
    try:
        report = build_scheduled_snapshot(
            args.root,
            engine_revision=args.engine_revision,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
        )
        output = write_scheduled_snapshot(report, args.output)
    except (OSError, TypeError, ValueError) as exc:
        print(f"MIZAN snapshot refused: {exc}", file=sys.stderr)
        return 2
    print(
        f"MIZAN snapshot: {report['snapshot']['status']} | "
        f"assessed={report['collection']['files_assessed']} "
        f"skipped={report['collection']['files_skipped']} "
        f"output={output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
