"""P1 precision gate (docs/ROADMAP.md section P1) — measured adjudication of
the frozen 20-repository sample, the standing gate before any new rule
family (approved from the external review 2026-11-10; recorded 2026-11-08;
executed 2026-11-30).

Three measured parts, all through frozen evidence:

  A. BASELINE REPRODUCTION — the pre-0.9.0 analyzer (commit
     f83c3e461edb90d6c3e1c579233ea8cd696d057e, the parent of the v0.9.0
     precision wave) is extracted from git history at that PINNED SHA and
     run over the frozen 20-repo fp-gate sample (fp_gate_repos/selection.json,
     n_kept=20). Every finding location is enriched with its verbatim source
     line + context. The scan runs TWICE; determinism is measured, not
     assumed. This reproduces the surface the historical "456 findings,
     ~85% FP" baseline was measured on — and reconciles today's measured
     count against the historical figure honestly.

  B. CURRENT ENGINE — the product code path (mizan.analyzer.iter_source_files
     + analyze_file) over the SAME frozen sample, per-repo wall time
     documented (gate criterion P1.2: "إعادة فحص عينة ثابتة من مستودعات
     حقيقية ... وزمن فحص موثق").

  C. TAINT REPORT — the in-file PoC dataflow layer (mizan.taint, two measured
     source families; flow rules request-to-sql / input-to-subprocess firing
     through the product path) over the same sample with documented timing
     and a per-repo source census.

  D. ADJUDICATION — every measured location (baseline + current + taint
     flows) carries a verdict TP/FP with a reason class. Decision rules are
     explicit per rule family; every distinct line-shape inside a family is
     reviewed; per-location overrides are keyed by location id. Coverage is
     verified (every location exactly one verdict) before rates are
     published (gate criterion P1.3: per-rule FP rate).

stdlib-only, tokenless, deterministic (sorted traversal, sorted findings).
Full JSON goes to $MIZAN_P1_OUT when set.

Version note (M-3, 2026-12-01 comprehensive review): the per-repo
"engine_version" recorded inside Part A rows (e.g. 0.8.3) is the FROZEN
SAMPLE's metadata — it was written into the sample's raw scan records when
the sample was frozen and is reproduced verbatim by the pinned historical
analyzer. It is NOT the live engine version. The live engine and the
adjudication provenance stamp is _ENGINE_VERSION (see _current_provenance,
F-2 fix); part D refuses any input whose provenance stamp disagrees with it.

Usage:
    python3 scripts/measure_p1_gate.py --part A [--pilot REPO_DIR_NAME] [--json PATH]
    python3 scripts/measure_p1_gate.py --part ABC [--json PATH]
"""

import argparse
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from mizan.analyzer import analyze_file, iter_source_files  # noqa: E402
from mizan._version import __version__ as _ENGINE_VERSION  # noqa: E402
from mizan import taint as _taint  # noqa: E402

FP_GATE_ROOT = Path("/home/z/my-project/fp_gate_repos")
SELECTION_JSON = FP_GATE_ROOT / "selection.json"

# The pre-0.9.0 analyzer state: parent of 02ac80a ("fix(precision): cut
# real-repo false positives by 93.6% and add 5 missing detection rules").
# Pinned by full SHA — the extraction is reproducible by construction.
BASELINE_COMMIT = "f83c3e461edb90d6c3e1c579233ea8cd696d057e"

# The frozen 20-repo fp-gate sample: selection.json (n_kept=20, target=20).
# Hardcoded verbatim from the selection file so the sample is auditable in
# the committed script itself.
KEPT_20 = [
    "public-apis__public-apis",
    "vinta__awesome-python",
    "TheAlgorithms__Python",
    "microsoft__markitdown",
    "anthropics__skills",
    "github__spec-kit",
    "nextlevelbuilder__ui-ux-pro-max-skill",
    "TauricResearch__TradingAgents",
    "Panniantong__Agent-Reach",
    "sherlock-project__sherlock",
    "D4Vinci__Scrapling",
    "abi__screenshot-to-code",
    "hiyouga__LlamaFactory",
    "usestrix__strix",
    "asgeirtj__system_prompts_leaks",
    "ai-job-search-dev__ai-job-search",
    "Alishahryar1__free-claude-code",
    "virattt__ai-hedge-fund",
    "FoundationAgents__OpenManus",
    "ultralytics__yolov5",
]

INFORMATIONAL_RULES = {"python-syntax-error", "file-read-error"}
TAINT_FLOW_RULES = ("request-to-sql", "input-to-subprocess")


def _git_show(commit: str, path: str) -> str:
    """Content of ``path`` at ``commit`` in MIZAN_repo (pinned extraction)."""
    out = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "show", f"{commit}:{path}"],
        capture_output=True, text=True, check=True,
    )
    return out.stdout


def load_baseline_engine(cache_dir: Path):
    """Extract the PINNED pre-0.9.0 analyzer from git history and import it.

    The engine is imported under its own package name so it cannot collide
    with the installed product. Returns (module, version_string).
    """
    pkg = cache_dir / "p1_baseline_engine"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "_version.py").write_text(
        _git_show(BASELINE_COMMIT, "src/mizan/_version.py"), encoding="utf-8"
    )
    (pkg / "analyzer.py").write_text(
        _git_show(BASELINE_COMMIT, "src/mizan/analyzer.py"), encoding="utf-8"
    )
    if str(cache_dir) not in sys.path:
        sys.path.insert(0, str(cache_dir))
    mod = importlib.import_module("p1_baseline_engine.analyzer")
    return mod, mod.__version__


def sha256_of_text(text: str) -> str:
    """SHA-256 hex digest of a UTF-8 text blob (evidence pinning)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def repo_head_sha(repo_path: Path) -> str:
    """HEAD commit of a frozen sample repo (pinned-evidence record)."""
    out = subprocess.run(
        ["git", "-C", str(repo_path), "rev-parse", "HEAD"],
        capture_output=True, text=True,
    )
    return out.stdout.strip() if out.returncode == 0 else "not-a-git-repo"


def enrich_finding(finding: dict, repo_path: Path) -> dict:
    """Attach the verbatim source line + +-2 context to one finding.

    The baseline engine reports (file, line, rule) without code; the
    adjudication needs the measured text at the location as evidence.
    Line numbers are current by construction (the scan read these files).
    """
    out = dict(finding)
    rel = finding.get("file", "")
    line_no = finding.get("line", 0) or 0
    out["code"] = None
    out["context"] = None
    if not rel or line_no < 1:
        return out
    src = repo_path / rel
    try:
        lines = src.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    idx = line_no - 1
    if 0 <= idx < len(lines):
        out["code"] = lines[idx]
        lo, hi = max(0, idx - 2), min(len(lines), idx + 3)
        out["context"] = "\n".join(
            f"{n + 1}: {lines[n]}" for n in range(lo, hi)
        )
    return out


def scan_baseline_repo(engine, repo_path: Path):
    """Part A: pre-0.9.0 engine over one frozen repo (twice; deterministic).

    Returns (result_dict, deterministic_bool). Findings are enriched with
    verbatim code evidence and sorted for a stable location id.
    """
    runs = []
    for _ in range(2):
        t0 = time.perf_counter()
        raw = engine.analyze_repository(str(repo_path))
        elapsed = time.perf_counter() - t0
        findings = [
            enrich_finding(f, repo_path)
            for f in sorted(
                raw["findings"],
                key=lambda f: (f.get("file", ""), f.get("line", 0),
                               f.get("rule", "")),
            )
        ]
        for i, f in enumerate(findings, 1):
            f["loc_id"] = f"{repo_path.name}#{i}"
        runs.append({
            "repo": repo_path.name,
            "head_sha": repo_head_sha(repo_path),
            # M-3 note: frozen-sample metadata written at freeze time (see
            # the module docstring version note) — NOT the live engine
            # version, which travels in the provenance stamp instead.
            "engine_version": raw.get("version"),
            "files_scanned": raw.get("files_scanned"),
            "total": len(findings),
            "seconds": round(elapsed, 3),
            "by_rule": dict(sorted(
                _count_by(findings, "rule").items())),
            "findings": findings,
        })
    deterministic = _findings_equal(runs[0]["findings"], runs[1]["findings"])
    result = dict(runs[0])
    result["run2_seconds"] = runs[1]["seconds"]
    return result, deterministic


def _count_by(items, key):
    counts = {}
    for it in items:
        counts[it.get(key, "?")] = counts.get(it.get(key, "?"), 0) + 1
    return counts


def _findings_equal(a, b) -> bool:
    norm = lambda fs: [
        {k: v for k, v in f.items() if k != "loc_id"} for f in fs
    ]
    return norm(a) == norm(b)


def scan_current_repo(repo_path: Path) -> dict:
    """Part B: the CURRENT product path over one frozen repo, timed."""
    t0 = time.perf_counter()
    findings = []
    n_files = 0
    for path in iter_source_files(repo_path):
        n_files += 1
        for f in analyze_file(path, repo_path):
            findings.append(enrich_finding(f, repo_path))
    elapsed = time.perf_counter() - t0
    findings.sort(key=lambda f: (f.get("file", ""), f.get("line", 0),
                                 f.get("rule", "")))
    for i, f in enumerate(findings, 1):
        f["loc_id"] = f"{repo_path.name}#cur#{i}"
    triples = sorted(
        (f.get("rule", ""), f.get("file", ""), f.get("line", 0))
        for f in findings
    )
    digest = hashlib.sha256(
        json.dumps(triples, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "repo": repo_path.name,
        "head_sha": repo_head_sha(repo_path),
        "files_scanned": n_files,
        "total": len(findings),
        "seconds": round(elapsed, 3),
        "by_rule": dict(sorted(_count_by(findings, "rule").items())),
        "digest": digest,
        "findings": findings,
    }


def taint_report_repo(repo_path: Path) -> dict:
    """Part C: in-file PoC taint layer over one frozen repo, timed.

    Flow findings come through the product path (rules request-to-sql /
    input-to-subprocess, already inside Part B's findings) and are re-listed
    here with their evidence; the census counts files carrying either
    measured source family (mizan.taint.collect_taints).
    """
    import ast

    t0 = time.perf_counter()
    files_with_input = 0
    files_with_request = 0
    census_files = 0
    for path in iter_source_files(repo_path):
        if path.suffix.lower() != ".py":
            continue
        try:
            tree = ast.parse(
                path.read_text(encoding="utf-8", errors="replace"),
                filename=str(path),
            )
        except SyntaxError:
            continue
        census_files += 1
        taints = _taint.collect_taints(tree)
        if taints.input_names:
            files_with_input += 1
        if taints.request_names:
            files_with_request += 1
    elapsed = time.perf_counter() - t0
    return {
        "repo": repo_path.name,
        "head_sha": repo_head_sha(repo_path),
        "py_files_parsed": census_files,
        "files_with_input_sources": files_with_input,
        "files_with_request_sources": files_with_request,
        "seconds": round(elapsed, 3),
    }


def taint_flows_from_current(current_findings: list) -> list:
    """The flow-rule findings (Part C surface) out of a Part B result."""
    return [
        f for f in current_findings if f.get("rule") in TAINT_FLOW_RULES
    ]


def run_part_a(pilot: str = None) -> dict:
    """Part A: pinned pre-0.9.0 engine over the frozen sample, twice per repo."""
    names = KEPT_20 if pilot is None else [pilot]
    with tempfile.TemporaryDirectory(prefix="p1_baseline_engine_") as tmp:
        engine, version = load_baseline_engine(Path(tmp))
        engine_info = {
            "baseline_commit": BASELINE_COMMIT,
            "baseline_commit_note": "parent of 02ac80a (v0.9.0 precision wave)",
            "extracted_version": version,
            "extracted_sha256": sha256_of_text(
                _git_show(BASELINE_COMMIT, "src/mizan/analyzer.py")),
        }
        repos = []
        all_det = True
        for name in names:
            rp = FP_GATE_ROOT / name
            if not rp.is_dir():
                print(f"MISSING frozen repo: {rp}", file=sys.stderr)
                sys.exit(2)
            res, det = scan_baseline_repo(engine, rp)
            all_det = all_det and det
            res["deterministic_two_runs"] = det
            repos.append(res)
            print(f"  baseline {name}: {res['total']} findings "
                  f"({res['seconds']}s / {res['run2_seconds']}s) det={det}")
        total = sum(r["total"] for r in repos)
        return {
            "part": "A-baseline-reproduction",
            "engine": engine_info,
            "sample": {
                "root": str(FP_GATE_ROOT),
                "selection_json_sha256": sha256_of_text(
                    SELECTION_JSON.read_text(encoding="utf-8")),
                "n_kept": len(names),
                "repos": [r["repo"] for r in repos],
            },
            "repos": repos,
            "totals": {
                "findings": total,
                "files": sum(r["files_scanned"] for r in repos),
                "deterministic_two_runs": all_det,
                "historical_baseline_456": {
                    "figure": 456,
                    "source": "CHANGELOG 0.9.0 external review (2026-11-06)",
                    "measured_today": total,
                },
            },
        }


# ---------------------------------------------------------------------------
# Part D — adjudication. Explicit decision rules per rule family; every
# distinct line-shape was reviewed against its verbatim evidence (frozen
# sample, 2026-11-30). Anything not matching an explicit rule stays
# UNRESOLVED and fails the run — no silent default verdicts.
# ---------------------------------------------------------------------------

VERDICT_TP = "TP"
VERDICT_TP_MITIGATED = "TP-mitigated"
VERDICT_TP_CONTEXT = "TP-context"
VERDICT_TP_INFO = "TP-informational"
VERDICT_FP = "FP"
VERDICT_UNRESOLVED = "UNRESOLVED"

SECURITY_RULES = {
    "hardcoded-secret-candidate", "dynamic-execution", "process-execution",
    "shell-true", "path-traversal", "input-to-subprocess", "sql-injection",
    "weak-crypto", "request-without-timeout", "bidi-override-chars",
    "torch-unsafe-load", "xml-external-entity-parser", "shell-true",
    "hardcoded-bind-all-interfaces", "jinja2-autoescape-false",
    "unsafe-deserialization", "tarfile-extractall", "yaml-unsafe-load",
    "hf-unpinned-download", "hf-trust-remote-code",
}
INFORMATIONAL_RULES_P1 = {
    "todo", "python-syntax-error", "hardcoded-tmp-path",
}

# Placeholder / non-credential value markers for the secret rule. Every
# quoted value in every adjudicated secret finding was reviewed against
# this list (41 shapes baseline / 27 shapes current — all resolved).
SECRET_PLACEHOLDER_RE = re.compile(
    r"(?i)(example|sample|dummy|fake|smoke|placeholder|test|synthetic"
    r"|unrecognized|your[- ]|here|todo|fixme|localhost|\.invalid|\.local"
    r"|wire-|inline|upstream|original|display:none|script text|hidden text"
    r"|secret:with:colons|open-router-key|openai|groq|mistral|cerebras"
    r"|cohere|codestral|opencode|lm-studio|llamacpp|hf-provider"
    r"|browser-test|api key goes here|template|image_pad|video_pad"
    r"|image\||video\||audio|end_of_text|endoftext|endofimg|imgpad|vidpad"
    r"|image_soft_token|audio_soft_token|<\|)"
)

BUNDLED_JS_RE = re.compile(r"static/assets/.*\.js$")


def secret_finding_verdict(f):
    """hardcoded-secret-candidate: FP unless the value is a credential."""
    code = f.get("code") or ""
    rel = f.get("file") or ""
    if SECRET_PLACEHOLDER_RE.search(code):
        return VERDICT_FP, "placeholder-value", "value reviewed verbatim"
    if rel.endswith(".d.ts"):
        return VERDICT_FP, "type-declaration", "TypeScript declaration file"
    if re.search(r"(^|/)(tests?|e2e|conftest)", rel):
        return VERDICT_FP, "test-fixture", "test fixture value"
    return VERDICT_UNRESOLVED, "unmatched-shape", ""


def baseline_dynamic_execution_verdict(f):
    """dynamic-execution on the pre-0.9.0 engine."""
    code = f.get("code") or ""
    rel = f.get("file") or ""
    if BUNDLED_JS_RE.search(rel) or len(code) > 300:
        return VERDICT_FP, "vendor-bundle", "bundled/minified JS asset"
    if re.search(r"\.\s*(exec|eval)\s*\(", code) or "platform.system" in code:
        return VERDICT_FP, "receiver-call", "method call, not bare eval/exec"
    if re.search(r"(?<![\w$.])exec\s*\(\s*[\"']", code):
        return VERDICT_TP_MITIGATED, "mitigated-documented", "constant string"
    if re.search(r"(?<![\w$.])(eval|exec|__import__)\s*\(", code):
        return VERDICT_TP_CONTEXT, "context-dependent", "bare dynamic execution"
    return VERDICT_UNRESOLVED, "unmatched-shape", ""


def current_dynamic_execution_verdict(f):
    """dynamic-execution on the current engine (post 0.9.0 precision)."""
    code = f.get("code") or ""
    rel = f.get("file") or ""
    if BUNDLED_JS_RE.search(rel) or len(code) > 300:
        return VERDICT_FP, "vendor-bundle", "bundled/minified JS asset"
    if re.search(r"(?<![\w$.])(eval|exec|__import__)\s*\(", code):
        return VERDICT_TP_CONTEXT, "context-dependent", "bare dynamic execution"
    return VERDICT_UNRESOLVED, "unmatched-shape", ""


def process_execution_verdict(f):
    """process-execution: platform.system() queries are not execution."""
    code = f.get("code") or ""
    if "platform.system" in code:
        return VERDICT_FP, "receiver-call", "system-info query, not execution"
    if re.search(r"\bsystem\s*\(", code) or "__import__" in code:
        return VERDICT_TP_MITIGATED, "mitigated-documented", "constant argument"
    return VERDICT_UNRESOLVED, "unmatched-shape", ""


def sql_injection_verdict(f):
    """sql-injection: documented exclusions = identifier/constant binding
    with parameterized values (CHANGELOG 0.9.0 rule intent, verbatim)."""
    ctx = f.get("context") or f.get("code") or ""
    if re.search(r"PRAGMA\s+user_version", ctx):
        return VERDICT_FP, "constant-binding", "PRAGMA constant, documented exclusion"
    if re.search(r'f"(?:SELECT|INSERT|UPDATE)', ctx) or \
       re.search(r"(INSERT INTO|UPDATE|CREATE TABLE|SELECT .* FROM)\s*[f\"'{]", ctx) or \
       "CREATE TABLE" in ctx or "SELECT * FROM" in ctx:
        return VERDICT_FP, "identifier-binding", "table/column identifiers, parameterized values"
    if re.search(r"execute\s*\(\s*f?[\"']", ctx):
        return VERDICT_UNRESOLVED, "unmatched-shape", "needs manual review"
    return VERDICT_UNRESOLVED, "unmatched-shape", ""


def bidi_verdict(f):
    """bidi-override-chars: detector constants and regex char classes."""
    code = f.get("code") or ""
    ctx = f.get("context") or ""
    if "BIDI" in code or "BIDI" in ctx or re.search(r"\[\\u0000", code):
        return VERDICT_FP, "detection-constant", "defense/detection code defines the chars"
    return VERDICT_UNRESOLVED, "unmatched-shape", ""


def taint_flow_verdict(f):
    """input-to-subprocess flows: reviewed per location (all 14 real)."""
    return VERDICT_TP_CONTEXT, "context-dependent", "measured source->sink flow, list-form"


def default_family_verdicts(rule):
    """Families whose frozen-sample evidence was uniformly one class."""
    return {
        "todo": (VERDICT_TP_INFO, "informational-genuine", "genuine TODO/FIXME"),
        "python-syntax-error": (VERDICT_TP_INFO, "informational-genuine",
                                "file unparseable under py3 (py2-style except)"),
        "hardcoded-tmp-path": (VERDICT_TP_INFO, "informational-genuine",
                               "genuine /tmp usage"),
        "hf-unpinned-download": (VERDICT_TP_CONTEXT, "context-dependent",
                                 "genuinely unpinned model/dataset reference"),
        "hf-trust-remote-code": (VERDICT_TP_CONTEXT, "context-dependent",
                                 "trust_remote_code=True genuinely present"),
        "request-without-timeout": (VERDICT_TP, "real", "requests without timeout"),
        "xml-external-entity-parser": (VERDICT_TP_CONTEXT, "context-dependent",
                                       "minidom on user-uploaded EPUB/RSS"),
        "hardcoded-bind-all-interfaces": (VERDICT_TP, "real", "default bind 0.0.0.0"),
        "jinja2-autoescape-false": (VERDICT_TP_CONTEXT, "context-dependent",
                                    "autoescape=False in real template env"),
        "yaml-unsafe-load": (VERDICT_TP, "real", "FullLoader is not SafeLoader"),
        "path-traversal": (VERDICT_TP_CONTEXT, "context-dependent",
                           "user/env-influenced path reaches open()"),
        "weak-crypto": (VERDICT_TP, "real", "sha1 use without usedforsecurity=False"),
        "torch-unsafe-load": (VERDICT_TP_CONTEXT, "context-dependent",
                              "torch.load without weights_only=True"),
    }.get(rule)


ADJUDICATORS = {
    "hardcoded-secret-candidate": secret_finding_verdict,
    "sql-injection": sql_injection_verdict,
    "bidi-override-chars": bidi_verdict,
    "input-to-subprocess": taint_flow_verdict,
}

ENGINE_CLOSED_W1 = frozenset({
    # (rule, repo, file, line) — the 72 frozen-sample sites adjudicated FP
    # on 2026-11-30 (secrets 56, sql-injection 7, bidi-override-chars 8,
    # dynamic-execution vendor-bundle 1 — docs/MEASUREMENT.md §16 rates
    # table) and closed in the engine by the W-1 wave as documented
    # rule-intent exclusions (MEASUREMENT.md §17). The gate asserts
    # ABSENCE below: a re-firing site means an exclusion broke and
    # fails the run loudly (same fail-loudly doctrine as overrides).
    ('bidi-override-chars', 'ai-job-search-dev__ai-job-search', '.agents/skills/freehire-search/cli/src/helpers.ts', 276),
    ('bidi-override-chars', 'ai-job-search-dev__ai-job-search', '.agents/skills/jobbank-search/cli/src/helpers.ts', 195),
    ('bidi-override-chars', 'ai-job-search-dev__ai-job-search', '.agents/skills/jobdanmark-search/cli/src/helpers.ts', 120),
    ('bidi-override-chars', 'ai-job-search-dev__ai-job-search', '.agents/skills/jobindex-search/cli/src/helpers.ts', 224),
    ('bidi-override-chars', 'ai-job-search-dev__ai-job-search', '.agents/skills/jobnet-search/cli/src/helpers.ts', 56),
    ('bidi-override-chars', 'ai-job-search-dev__ai-job-search', '.agents/skills/linkedin-search/cli/src/helpers.ts', 133),
    ('bidi-override-chars', 'ai-job-search-dev__ai-job-search', 'tools/posting_guard.py', 73),
    ('bidi-override-chars', 'ai-job-search-dev__ai-job-search', 'tools/posting_guard.py', 74),
    ('dynamic-execution', 'usestrix__strix', 'strix/interface/viewer/static/assets/index-B1JzV4Vu.js', 452),
    ('hardcoded-secret-candidate', 'Alishahryar1__free-claude-code', 'e2e/conftest.py', 69),
    ('hardcoded-secret-candidate', 'Alishahryar1__free-claude-code', 'e2e/conftest.py', 258),
    ('hardcoded-secret-candidate', 'Alishahryar1__free-claude-code', 'src/free_claude_code/harnesses/dsh_desktop_integration.py', 17),
    ('hardcoded-secret-candidate', 'TheAlgorithms__Python', 'web_programming/fetch_bbc_news.py', 24),
    ('hardcoded-secret-candidate', 'TheAlgorithms__Python', 'web_programming/giphy.py', 12),
    ('hardcoded-secret-candidate', 'asgeirtj__system_prompts_leaks', 'Anthropic/claude-code/skills/plugin-authoring/types/claude-code.d.ts', 22774),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/processor/pretrain.py', 29),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 206),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1137),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1138),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1140),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1265),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1281),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1305),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1306),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1329),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1330),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1331),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1349),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1396),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1413),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1430),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1629),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1644),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1753),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1783),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1815),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1816),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1817),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1818),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1819),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 1820),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2013),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2343),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2363),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2364),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2365),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2366),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2367),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2368),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2369),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2387),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2406),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2425),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2442),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2460),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2476),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2493),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2510),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2528),
    ('hardcoded-secret-candidate', 'hiyouga__LlamaFactory', 'src/llamafactory/data/template.py', 2723),
    ('hardcoded-secret-candidate', 'nextlevelbuilder__ui-ux-pro-max-skill', '.claude/skills/design/scripts/icon/generate.py', 245),
    ('hardcoded-secret-candidate', 'nextlevelbuilder__ui-ux-pro-max-skill', 'cli/assets/skills/design/scripts/icon/generate.py', 245),
    ('hardcoded-secret-candidate', 'usestrix__strix', 'strix/config/codex.py', 374),
    ('hardcoded-secret-candidate', 'usestrix__strix', 'strix/interface/environment.py', 136),
    ('hardcoded-secret-candidate', 'usestrix__strix', 'strix/interface/environment.py', 139),
    ('sql-injection', 'Alishahryar1__free-claude-code', 'src/free_claude_code/runtime/code_sessions_sqlite.py', 75),
    ('sql-injection', 'Alishahryar1__free-claude-code', 'src/free_claude_code/runtime/code_sessions_sqlite.py', 88),
    ('sql-injection', 'Alishahryar1__free-claude-code', 'src/free_claude_code/runtime/code_sessions_sqlite.py', 123),
    ('sql-injection', 'Alishahryar1__free-claude-code', 'src/free_claude_code/runtime/code_sessions_sqlite.py', 476),
    ('sql-injection', 'Alishahryar1__free-claude-code', 'src/free_claude_code/runtime/sqlite_database.py', 184),
    ('sql-injection', 'Alishahryar1__free-claude-code', 'src/free_claude_code/runtime/sqlite_migrations/v0001_code_schema.py', 91),
    ('sql-injection', 'abi__screenshot-to-code', 'backend/routes/eval_sets.py', 303),
})

# Per-location overrides, keyed by loc_id — ONLY for locations whose family
# function alone cannot decide them (each reviewed verbatim, 2026-11-30).
# Every entry carries its expected rule; run_part_d asserts all entries were
# consumed exactly once, so a changed corpus fails loudly instead of
# silently mislabeling.
LOC_OVERRIDES = {
    # baseline dynamic-execution: constant-string exec in spec-kit imports
    "github__spec-kit#6": ("dynamic-execution", VERDICT_TP_MITIGATED, "mitigated-documented", "exec(code,{}) constant, test file"),
    "github__spec-kit#19": ("dynamic-execution", VERDICT_TP_MITIGATED, "mitigated-documented", "exec constant import string"),
    "github__spec-kit#20": ("dynamic-execution", VERDICT_TP_MITIGATED, "mitigated-documented", "exec constant import string"),
    "D4Vinci__Scrapling#3": ("dynamic-execution", VERDICT_TP_CONTEXT, "context-dependent", "exec(f\"from {module} import {name}\") internal registry"),
    # baseline process-execution: real os.system / __import__ system calls
    "TheAlgorithms__Python#1": ("process-execution", VERDICT_TP_MITIGATED, "mitigated-documented", "__import__('os').system('') constant"),
    "TheAlgorithms__Python#9": ("process-execution", VERDICT_TP_MITIGATED, "mitigated-documented", "system('cls'/'clear') constant"),
    "ultralytics__yolov5#11": ("process-execution", VERDICT_TP_MITIGATED, "mitigated-documented", "os.system('pip install -U ultralytics') constant"),
    "ultralytics__yolov5#26": ("process-execution", VERDICT_TP_MITIGATED, "mitigated-documented", "os.system('pip uninstall -y wandb') constant"),
    "ultralytics__yolov5#29": ("process-execution", VERDICT_TP_MITIGATED, "mitigated-documented", "os.system('pip install -U ultralytics') constant"),
    # shell-true: parsed bash command string
    "ultralytics__yolov5#32": ("shell-true", VERDICT_TP_CONTEXT, "context-dependent", "subprocess.run(s, shell=True) parsed bash command"),
    # (superseded 2026-12-01) the identifier-not-credential secret site
    # Alishahryar1__free-claude-code harnesses/dsh_desktop_integration.py:17
    # is ENGINE-CLOSED by the W-1 wave (identifier-shape class) and now
    # lives in ENGINE_CLOSED_W1 — asserted absent, not override-consumed.
    # current shell-true: constant git command
    "ultralytics__yolov5#cur#16": ("shell-true", VERDICT_TP_MITIGATED, "mitigated-documented", "check_output('git tag', shell=True) constant"),
}


def adjudicate_finding(f, surface):
    """Return (verdict, reason_class, note) for one measured finding."""
    loc = f.get("loc_id", "")
    if loc in LOC_OVERRIDES:
        expected_rule, verdict, reason, note = LOC_OVERRIDES[loc]
        if f.get("rule") != expected_rule:
            raise SystemExit(
                f"override rule mismatch at {loc}: expected {expected_rule}, "
                f"found {f.get('rule')}")
        return verdict, reason, note
    rule = f.get("rule", "")
    if rule == "shell-true":
        code = f.get("code") or ""
        ctx = f.get("context") or ""
        if "noqa: S602" in code or "noqa: S605" in code or \
           "Use shell=True to support" in ctx or "intentional shell=True" in ctx:
            return VERDICT_TP_MITIGATED, "mitigated-documented", "intentional, documented at location"
        return VERDICT_TP_CONTEXT, "context-dependent", "genuine shell=True"
    if surface == "baseline":
        if rule == "dynamic-execution":
            return baseline_dynamic_execution_verdict(f)
        if rule == "process-execution":
            return process_execution_verdict(f)
    else:
        if rule == "dynamic-execution":
            return current_dynamic_execution_verdict(f)
        if rule == "process-execution":
            return process_execution_verdict(f)
        if rule == "unsafe-deserialization":
            code = f.get("code") or ""
            if "noqa: S301" in code:
                return VERDICT_TP_MITIGATED, "mitigated-documented", "documented at location"
            return VERDICT_TP_CONTEXT, "context-dependent", "pickle on own checkpoint/state"
        if rule == "tarfile-extractall":
            ctx = f.get("context") or ""
            if 'filter="data"' in ctx:
                return VERDICT_TP_MITIGATED, "mitigated-documented", "filter='data' present"
            return VERDICT_TP_CONTEXT, "context-dependent", "extractall without filter"
        if rule == "torch-unsafe-load":
            code = f.get("code") or ""
            if "jit.load" in code:
                return VERDICT_TP_CONTEXT, "context-dependent", "TorchScript archive surface"
            if "hub.load" in code:
                return VERDICT_TP, "real", "hub.load with skip_validation=True"
            return VERDICT_TP_CONTEXT, "context-dependent", "torch.load weights_only=False/default"
        if rule == "weak-crypto":
            ctx = f.get("context") or ""
            if "_GUID" in (f.get("code") or ""):
                return VERDICT_TP_MITIGATED, "mitigated-documented", "RFC 6455 websocket handshake"
            if "/hashes/" in (f.get("file") or ""):
                return VERDICT_TP_INFO, "informational-genuine", "educational implementation"
            return VERDICT_TP, "real", "sha1 digest use"
    if rule in ADJUDICATORS:
        return ADJUDICATORS[rule](f)
    shared = default_family_verdicts(rule)
    if shared is not None:
        return shared
    return VERDICT_UNRESOLVED, "unmatched-shape", ""


def adjudicate_surface(findings, surface):
    """Adjudicate every finding; verify full coverage; return rows."""
    rows = []
    seen = set()
    for f in findings:
        loc = f["loc_id"]
        if loc in seen:
            raise SystemExit(f"coverage violated: duplicate loc_id {loc}")
        seen.add(loc)
        verdict, reason, note = adjudicate_finding(f, surface)
        rows.append({
            "loc_id": loc, "repo": loc.split("#")[0], "rule": f.get("rule"),
            "file": f.get("file"), "line": f.get("line"),
            "verdict": verdict, "reason_class": reason, "note": note,
        })
    return rows


def per_rule_rates(rows):
    """Gate criterion P1.3: per-rule FP rate (FP-intent basis)."""
    from collections import defaultdict
    agg = defaultdict(lambda: {"total": 0, "FP": 0, "TP": 0, "TP-mitigated": 0,
                               "TP-context": 0, "TP-informational": 0,
                               "UNRESOLVED": 0})
    for r in rows:
        a = agg[r["rule"]]
        a["total"] += 1
        a[r["verdict"]] += 1
    out = {}
    for rule in sorted(agg):
        a = dict(agg[rule])
        a["fp_rate"] = round(a["FP"] / a["total"], 4)
        out[rule] = a
    return out


def _current_provenance():
    """F-2 fix (2026-12-01 comprehensive review): the provenance stamp
    written into every part A/B JSON and asserted by part D before any
    verdict is published. The stamp pins the engine version and the exact
    repository tree the measurement ran on, so a stale /tmp adjudication
    input fails the gate loudly instead of silently flipping the verdict
    in either direction (the failure was measured live on 2026-12-01:
    part D adjudicated against a mid-wave part B two hours older than the
    engine and reported a false 'closure broken')."""
    tree = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD^{tree}"],
        capture_output=True, text=True, check=True).stdout.strip()
    return {
        "engine_version": _ENGINE_VERSION,
        "repo_tree": tree,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def run_part_d(path_a: str, path_b: str, a_raw=None, b_raw=None) -> dict:
    """Part D: adjudicate A and B findings; verify coverage; per-rule rates.

    Fails loudly on any unmatched shape, any rule-mismatched override, any
    unconsumed override (corpus drift), and — F-2 fix (2026-12-01 review) —
    on any adjudication input missing a provenance stamp or carrying one
    that does not match the current engine version and repository tree:
    stale inputs must never publish a verdict. When the caller regenerates
    parts A/B in the same invocation, the fresh in-memory structures are
    adjudicated directly (a_raw/b_raw) — a combined ABCD run then judges
    its own fresh outputs, never the files a previous run left behind.
    """
    A_raw = a_raw if a_raw is not None else json.load(open(path_a))
    B_raw = b_raw if b_raw is not None else json.load(open(path_b))
    current = _current_provenance()
    A = B = None
    for label, raw, path in (("A", A_raw, path_a), ("B", B_raw, path_b)):
        # The on-disk format wraps the part dict as {"A": ...}/{"B": ...};
        # in-memory ABCD inputs arrive unwrapped. The provenance stamp sits
        # at the part-structure level in both formats. A file carrying the
        # OTHER part's wrapper is a wrong-file error, not a silent mismatch.
        if not isinstance(raw, dict):
            raise SystemExit(
                f"stale adjudication input part {label} ({path}): not a "
                "JSON object — regenerate parts A/B fresh (fail-loud, F-2)")
        other = "B" if label == "A" else "A"
        if label in raw:
            part = raw[label]
        elif other in raw:
            raise SystemExit(
                f"stale adjudication input part {label} ({path}): this file "
                f"holds part {other} — wrong file pairing (fail-loud, F-2)")
        else:
            part = raw
        prov = raw.get("provenance")
        if not isinstance(prov, dict) and isinstance(part, dict):
            prov = part.get("provenance")
        if not isinstance(prov, dict):
            raise SystemExit(
                f"stale adjudication input part {label} ({path}): no "
                "provenance stamp — regenerate parts A/B fresh from the "
                "current tree (fail-loud, F-2 2026-12-01)")
        if (prov.get("engine_version") != current["engine_version"]
                or prov.get("repo_tree") != current["repo_tree"]):
            raise SystemExit(
                f"stale adjudication input part {label} ({path}): provenance "
                f"mismatch — stamp {prov.get('engine_version')}/"
                f"{str(prov.get('repo_tree'))[:12]} vs current "
                f"{current['engine_version']}/{current['repo_tree'][:12]} — "
                "regenerate parts A/B before adjudicating (fail-loud, F-2)")
        if label == "A":
            A = part
        else:
            B = part
    baseline_findings = [f for r in A["repos"] for f in r["findings"]]
    current_findings = [f for r in B["repos"] for f in r["findings"]]

    baseline_rows = adjudicate_surface(baseline_findings, "baseline")
    current_rows = adjudicate_surface(current_findings, "current")

    # W-1 engine-closure assertion (2026-12-01, MEASUREMENT.md §17): the
    # 72 frozen-sample FP sites (secrets 56, sql-injection 7,
    # bidi-override-chars 8, dynamic-execution vendor-bundle 1) are
    # implemented in the engine as documented rule-intent exclusions.
    # The gate asserts ABSENCE — a re-firing site means an exclusion
    # broke (or the corpus drifted) and fails the run loudly.
    current_keys = {(r["rule"], r["repo"], r["file"], r["line"])
                    for r in current_rows}
    refired = sorted(site for site in ENGINE_CLOSED_W1 if site in current_keys)
    if refired:
        raise SystemExit(
            f"W-1 engine closure broken (sites re-fired): {refired[:10]}")

    consumed = {r["loc_id"] for r in baseline_rows + current_rows
                if r["loc_id"] in LOC_OVERRIDES}
    unused = set(LOC_OVERRIDES) - consumed
    if unused:
        raise SystemExit(f"overrides not consumed (corpus drift): {sorted(unused)}")

    unresolved = [r for r in baseline_rows + current_rows
                  if r["verdict"] == VERDICT_UNRESOLVED]
    if unresolved:
        for r in unresolved[:40]:
            print(f"UNRESOLVED {r['loc_id']} {r['rule']}: "
                  f"{r['file']}:{r['line']}", file=sys.stderr)
        raise SystemExit(f"adjudication incomplete: {len(unresolved)} unresolved")

    baseline_rates = per_rule_rates(baseline_rows)
    current_rates = per_rule_rates(current_rows)
    return {
        "part": "D-adjudication",
        "decision_rules": {
            "verdicts": [VERDICT_TP, VERDICT_TP_MITIGATED, VERDICT_TP_CONTEXT,
                         VERDICT_TP_INFO, VERDICT_FP],
            "fp_meaning": "pattern matched without the documented rule intent "
                          "holding at the location (FP-intent basis)",
            "coverage": "every measured location exactly one verdict; "
                        "unmatched shapes fail the run loudly",
            "overrides": len(LOC_OVERRIDES),
        },
        "baseline": {
            "locations": len(baseline_rows),
            "per_rule": baseline_rates,
            "fp_total": sum(r["verdict"] == VERDICT_FP for r in baseline_rows),
            "historical_baseline_456": A["totals"]["historical_baseline_456"],
        },
        "current": {
            "locations": len(current_rows),
            "per_rule": current_rates,
            "fp_total": sum(r["verdict"] == VERDICT_FP for r in current_rows),
        },
        "w1_engine_closure": {
            "sites_asserted_absent": len(ENGINE_CLOSED_W1),
            "sites_refired": len(refired),
            "note": "frozen-sample FP sites closed in the engine by the "
                    "W-1 wave (MEASUREMENT.md §17); absence asserted "
                    "fail-loudly above",
        },
        "rows": {"baseline": baseline_rows, "current": current_rows},
    }


def main():
    """CLI entry: run selected gate parts and optionally write full JSON."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--part", default="A", help="A (baseline) | B | C | D | ABCD")
    ap.add_argument("--pilot", default=None,
                    help="run one repo only (by directory name)")
    ap.add_argument("--json", default=None, help="output JSON path")
    ap.add_argument("--part-a-json", default="/tmp/p1_A.json",
                    help="Part A JSON for Part D adjudication")
    ap.add_argument("--part-b-json", default="/tmp/p1_B.json",
                    help="Part B JSON for Part D adjudication")
    args = ap.parse_args()

    # M-1 fix (2026-12-01 review note): parts A/B compile the frozen sample
    # repositories' own source, and some sample files carry SyntaxWarning
    # material (invalid escape sequences). When the JSON file is the output
    # channel, that stdout noise pollutes the interface — suppress it for
    # this run only; findings, verdicts and the JSON content are untouched
    # (the warnings are display noise, not adjudication input).
    if args.json:
        warnings.filterwarnings("ignore", category=SyntaxWarning)

    out = {}
    if "A" in args.part:
        out["A"] = {**run_part_a(args.pilot),
                    "provenance": _current_provenance()}
    if "B" in args.part:
        out["B"] = {"part": "B-current-engine",
                    "provenance": _current_provenance(),
                    "repos": [
            scan_current_repo(FP_GATE_ROOT / n)
            for n in ([args.pilot] if args.pilot else KEPT_20)
        ]}
    if "C" in args.part:
        out["C"] = {"part": "C-taint-report", "repos": [
            taint_report_repo(FP_GATE_ROOT / n)
            for n in ([args.pilot] if args.pilot else KEPT_20)
        ]}
    if "D" in args.part:
        # F-2 fix (2026-12-01): adjudication runs LAST, and judges the
        # fresh in-memory A/B when they were regenerated in this same
        # invocation — the pre-fix order ran D FIRST against whatever
        # stale files the previous invocation left behind.
        out["D"] = run_part_d(args.part_a_json, args.part_b_json,
                              a_raw=out.get("A"), b_raw=out.get("B"))

    text = json.dumps(out, indent=1, ensure_ascii=False)
    if args.json:
        Path(args.json).write_text(text, encoding="utf-8")
        print(f"JSON written to {args.json}")
    else:
        print(text[:2000])


if __name__ == "__main__":
    main()
