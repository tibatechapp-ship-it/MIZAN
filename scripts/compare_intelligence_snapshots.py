#!/usr/bin/env python3
"""Compare two scheduled MIZAN intelligence snapshot reports."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mizan.scheduled_intelligence import compare_scheduled_snapshots


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, help="previous snapshot report JSON")
    parser.add_argument("--after", required=True, help="current snapshot report JSON")
    parser.add_argument("--output", required=True, help="delta report JSON output")
    args = parser.parse_args()
    try:
        before = json.loads(Path(args.before).read_text(encoding="utf-8"))
        after = json.loads(Path(args.after).read_text(encoding="utf-8"))
        delta = compare_scheduled_snapshots(before, after)
        target = Path(args.output).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_text(
            json.dumps(delta, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        temporary.replace(target)
    except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
        print(f"MIZAN snapshot comparison refused: {exc}", file=sys.stderr)
        return 2
    status = delta["delta"]["status"]
    print(
        f"MIZAN snapshot delta: {status} | "
        f"added_findings={len(delta['delta']['finding_changes']['added'])} "
        f"removed_findings={len(delta['delta']['finding_changes']['removed'])} "
        f"changed_files={len(delta['delta']['source_changes']['changed'])} "
        f"baseline_migration={delta.get('baseline_migration', False)}"
    )
    if delta.get("baseline_migration") is True:
        print("Legacy complete baseline lacks provenance; current snapshot establishes the provenance baseline.")
        return 0
    if delta.get("provenance_complete") is True and delta.get("collection_complete") is True:
        if status != "complete":
            print("Snapshot delta is explicitly partial because static analysis emitted diagnostics; collection and provenance are complete.")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
