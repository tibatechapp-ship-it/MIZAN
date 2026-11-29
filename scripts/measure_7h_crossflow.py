#!/usr/bin/env python3
"""7-H measurement: shipped single-file PoC vs experimental crossflow engine.

Method (recorded in docs/security/notes/ decision memo + MEASUREMENT.md):

  * Corpus: /home/z/my-project/fp_gate_repos — 23 git-pinned repositories
    (fingerprint = HEAD SHA per repo), ~5.2k Python files. Same frozen
    sample the product FP gate uses.
  * Engines compared at ENGINE level over the SAME two sink shapes
    (request-to-sql, path-traversal) and the SAME two source families.
    The product's structural-rule dedup is NOT part of either side.
  * POC side: src/mizan/taint.py semantics (single file, module scope).
  * Experimental side: src/mizan/experimental/crossflow.py (function
    scopes + cross-module summary flow), one run per repository.
  * Outputs: JSON in /tmp/7h_crossflow_results.json with every finding,
    both deltas, timings, corpus fingerprints — then the deltas are
    adjudicated by hand (TP / FP / uncertain) and the adjudication is
    transcribed into the memo. The script does not adjudicate.
"""

import ast
import json
import sys
import time
from pathlib import Path

CORPUS = Path("/home/z/my-project/fp_gate_repos")
OUT = Path("/tmp/7h_crossflow_results.json")

sys.path.insert(0, "/home/z/my-project/MIZAN_repo/src")
import ast as _ast  # noqa: E402
from mizan.experimental.crossflow import CrossFlowEngine  # noqa: E402
from mizan import taint as poc  # noqa: E402


def poc_findings(rel, text):
    """Single-file, module-scope PoC engine (taint.py semantics)."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None  # unparseable — excluded from both sides
    taints = poc.collect_taints(tree)
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Attribute):
            name = node.func.attr
        elif isinstance(node.func, ast.Name):
            name = node.func.id
        else:
            continue
        if (name in {"execute", "executemany", "executescript"}
                and isinstance(node.func, ast.Attribute) and node.args
                and poc.expr_tainted(node.args[0], taints.request_names,
                                     poc.is_request_source)):
            out.append([rel, node.lineno, "request-to-sql"])
        if (name == "open" and node.args
                and not isinstance(node.func, ast.Attribute)
                and poc.expr_tainted(node.args[0], taints.input_names,
                                     poc.is_input_source)):
            out.append([rel, node.lineno, "path-traversal"])
    return out


def main():
    """Run the frozen 23-repo corpus on both engines and print the decision record."""
    results = {"repos": [], "totals": {}}
    total_poc = total_cf = 0
    total_poc_t = total_cf_t = 0.0
    only_poc_set = only_cf_set = same = 0
    unparsed = 0
    total_unresolved = 0

    for repo in sorted(p for p in CORPUS.iterdir() if (p / ".git").exists()):
        sha = ""
        try:
            import subprocess
            sha = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=30).stdout.strip()
        except Exception:
            sha = "unknown"
        files, unparseable = [], 0
        for py in repo.rglob("*.py"):
            try:
                text = py.read_text(encoding="utf-8", errors="replace")
            except Exception:
                unparseable += 1
                continue
            rel = f"{repo.name}/{py.relative_to(repo)}"
            files.append((rel, text))

        # POC engine: per file
        t0 = time.perf_counter()
        poc_hits, skipped = [], 0
        for rel, text in files:
            r = poc_findings(rel, text)
            if r is None:
                skipped += 1
                continue
            poc_hits.extend(r)
        t_poc = time.perf_counter() - t0

        # Experimental engine: one run per repository
        t0 = time.perf_counter()
        try:
            engine = CrossFlowEngine()
            for rel, text in files:
                try:
                    engine.add_module(rel, _ast.parse(text))
                except SyntaxError:
                    continue
            cf_hits = [list(f.as_tuple()) for f in engine.run()]
            cf_unresolved = engine._unresolved
        except RecursionError:
            cf_hits = None  # recorded honestly, repo flagged
            cf_unresolved = None
        t_cf = time.perf_counter() - t0

        if cf_hits is None:
            entry = {
                "repo": repo.name, "sha": sha, "files": len(files),
                "skipped_syntax": skipped, "poc_findings": len(poc_hits),
                "crossflow": "RecursionError", "poc_time_s": round(t_poc, 3),
            }
            results["repos"].append(entry)
            continue

        poc_set = {tuple(h) for h in poc_hits}
        cf_set = {tuple(h) for h in cf_hits}
        delta_cf = sorted(cf_set - poc_set)
        delta_poc = sorted(poc_set - cf_set)
        total_poc += len(poc_set)
        total_cf += len(cf_set)
        total_poc_t += t_poc
        total_cf_t += t_cf
        only_poc_set += len(delta_poc)
        only_cf_set += len(delta_cf)
        same += len(poc_set & cf_set)
        unparsed += skipped
        total_unresolved += cf_unresolved

        results["repos"].append({
            "repo": repo.name, "sha": sha, "files": len(files),
            "skipped_syntax": skipped,
            "poc_findings": len(poc_set), "crossflow_findings": len(cf_set),
            "same": len(poc_set & cf_set),
            "crossflow_only": [list(h) for h in delta_cf],
            "poc_only": [list(h) for h in delta_poc],
            "poc_time_s": round(t_poc, 3), "crossflow_time_s": round(t_cf, 3),
            "unresolved_calls": cf_unresolved,
        })
        print(f"{repo.name}: poc={len(poc_set)} cf={len(cf_set)} "
              f"cf_only={len(delta_cf)} poc_only={len(delta_poc)} "
              f"poc_t={t_poc:.2f}s cf_t={t_cf:.2f}s "
              f"unres={cf_unresolved}", flush=True)

    results["totals"] = {
        "poc_findings": total_poc, "crossflow_findings": total_cf,
        "identical": same, "crossflow_only": only_cf_set,
        "poc_only_lost": only_poc_set,
        "poc_total_time_s": round(total_poc_t, 3),
        "crossflow_total_time_s": round(total_cf_t, 3),
        "unparseable_files_excluded": unparsed,
        "unresolved_calls_total": total_unresolved,
    }
    OUT.write_text(json.dumps(results, indent=1), encoding="utf-8")
    print("=== TOTALS:", json.dumps(results["totals"]))


if __name__ == "__main__":
    main()
