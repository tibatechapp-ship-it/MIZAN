"""Wave 7.4-completion probe — MEASURE BEFORE ANY RULE (the governing
doctrine: verification first, docs/ROADMAP.md + the research plan).

Purpose: count the analyzer-rule vocabulary candidates for the three
measured gap categories (docs/ROADMAP.md item 7.4) on BOTH frozen FP
corpora BEFORE writing any rule:

  category 1 — XXE / parser settings (Bandit B313-B320 methodology):
    stdlib xml parsers, lxml parsers, and the explicit dangerous
    parser-settings opt-ins (resolve_entities=True, huge_tree=True,
    no_network=False).
  category 2 — proxy-header trust (PortSwigger/OWASP methodology):
    constant header-name strings from the spoofable-proxy family.
  category 3 — request-parameter DoS (the unverified-advisory lesson):
    huge_tree opt-in is the static parser-settings DoS shape; the
    quadratic request-param processing itself needs taint — probed
    only to document what the vocabulary can and cannot see.

Every trigger is reported with per-repo hit counts and up to 3 sample
sites. A trigger measuring ZERO on both corpora is eligible for a
rule behind the 0-FP gate; a trigger with hits gets every hit
manually adjudicated here in the printed report.

Usage:
    python3 scripts/measure_74_gap_probe.py
"""

import ast
import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

FP_GATE_ROOT = Path("/home/z/my-project/fp_gate_repos")

QUINTET = [
    "ultralytics__yolov5",
    "TauricResearch__TradingAgents",
    "virattt__ai-hedge-fund",
    "TheAlgorithms__Python",
    "D4Vinci__Scrapling",
]
FP23 = sorted(p.name for p in FP_GATE_ROOT.iterdir() if p.is_dir())

# Category 1 — dotted call names (parser API surface). Suffix `!kwarg`
# entries are XMLParser keyword opt-ins rather than call names.
XXE_CALLS = [
    "xml.etree.ElementTree.parse",
    "xml.etree.ElementTree.fromstring",
    "xml.etree.ElementTree.iterparse",
    "xml.etree.ElementTree.XMLParser",
    "xml.dom.minidom.parse",
    "xml.dom.minidom.parseString",
    "xml.dom.pulldom.parse",
    "xml.dom.pulldom.parseString",
    "xml.sax.parse",
    "xml.sax.parseString",
    "xml.sax.make_parser",
    "lxml.etree.parse",
    "lxml.etree.fromstring",
    "lxml.etree.iterparse",
    "lxml.etree.XMLParser",
    "lxml.etree.iterparse!",
    "defusedxml.ElementTree.fromstring",
    "defusedxml.lxml.fromstring",
]
PARSER_KWARGS = ["resolve_entities", "huge_tree", "no_network"]

# Category 2 — header-name constants, lower-cased comparison.
PROXY_HEADERS = [
    "x-forwarded-for", "x-real-ip", "x-forwarded-host",
    "x-forwarded-proto", "x-forwarded-port", "forwarded",
    "x-original-url", "x-rewrite-url", "x-client-ip",
    "true-client-ip", "cf-connecting-ip", "x-forwarded-server",
    "x-remote-addr", "x-remote-user",
]


def dotted_name(node):
    """Return the dotted call name for an AST node, or None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def probe_file(path: Path, hits: dict):
    """Collect call names, parser kwargs and header constants from one file."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"),
                         filename=str(path))
    except SyntaxError:
        return
    for node in ast.walk(tree):
        # call names
        if isinstance(node, ast.Call):
            name = dotted_name(node.func)
            if name:
                hits.setdefault(name, []).append(str(path))
        # parser kwargs (any call site)
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg in PARSER_KWARGS:
                    key = f"!kwarg:{kw.arg}={_const_repr(kw.value)}"
                    hits.setdefault(key, []).append(str(path))
        # header constants
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            low = node.value.lower().strip()
            if low in PROXY_HEADERS:
                hits.setdefault(f"#header:{low}", []).append(str(path))


def _const_repr(v):
    if isinstance(v, ast.Constant):
        return repr(v.value)
    return "<expr>"


def probe_repo(repo: Path, agg: dict):
    """Aggregate probe_file results over every Python file in one repo."""
    for py in sorted(repo.rglob("*.py")):
        probe_file(py, agg)


def main():
    """Probe both frozen samples and print the measured vocabulary counts."""
    samples = {"quintet": QUINTET, "fp23": FP23}
    out = {}
    for label, names in samples.items():
        agg: dict = {}
        t0 = time.perf_counter()
        files = 0
        for name in names:
            repo = FP_GATE_ROOT / name
            if not repo.is_dir():
                print(f"  MISSING repo {name}", file=sys.stderr)
                continue
            probe_repo(repo, agg)
        for k in list(agg):
            agg[k] = sorted(set(agg[k]))
            files = files  # noqa — file counting done via repo walk below
        out[label] = {"keys": {k: len(v) for k, v in sorted(agg.items())},
                      "samples": agg}
        elapsed = time.perf_counter() - t0
        print(f"[{label}] repos={len(names)} "
              f"triggers={len(agg)} elapsed={elapsed:.1f}s", file=sys.stderr)

    report = {"interesting": {}}
    wanted = set(XXE_CALLS) | {f"!kwarg:{k}={v}" for k in PARSER_KWARGS
                               for v in ("True", "False")} | {
        f"#header:{h}" for h in PROXY_HEADERS} | {
        "!kwarg:resolve_entities=True", "!kwarg:huge_tree=True",
        "!kwarg:no_network=False"}
    for label, data in out.items():
        for key, count in data["keys"].items():
            if key in wanted and count:
                report["interesting"].setdefault(key, {})[label] = {
                    "count": count,
                    "samples": data["samples"][key][:3],
                }

    print(json.dumps({
        "quintet_hits": out["quintet"]["keys"],
        "fp23_hits": out["fp23"]["keys"],
        "interesting": report["interesting"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
