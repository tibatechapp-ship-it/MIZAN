"""Conservative registry for built-in Python AST security rules.

A catalog entry is not proof that a rule was applicable or evaluated.
Until a rule has an explicit evaluator hook, its live execution state stays
unknown. Finding emission is tracked separately and never increments the
evaluated counter.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RuleDefinition:
    rule_id: str
    rule_version: str
    owner: str
    language: str
    scope: str
    evidence_type: str
    implementation: str
    evaluator_instrumented: bool = False


PYTHON_AST_RULES = (
    "ai-dangerous-deserialization",
    "cors-wildcard-with-credentials",
    "django-mark-safe",
    "dynamic-execution",
    "ftplib-import",
    "flask-debug-enabled",
    "hardcoded-bind-all-interfaces",
    "hardcoded-tmp-path",
    "hf-trust-remote-code",
    "hf-unpinned-download",
    "insecure-tempfile",
    "input-to-subprocess",
    "jinja2-autoescape-false",
    "jwt-verification-disabled",
    "paramiko-exec-command",
    "path-traversal",
    "process-execution",
    "request-to-sql",
    "request-to-ssrf",
    "request-without-timeout",
    "shell-true",
    "sql-injection",
    "ssl-insecure-version",
    "ssl-unverified-context",
    "tarfile-extractall",
    "telnetlib-import",
    "tls-verification-disabled",
    "torch-unsafe-load",
    "unsafe-deserialization",
    "untrusted-proxy-header-trust",
    "weak-crypto",
    "weak-crypto-key-size",
    "xml-external-entity-parser",
    "xml-parser-dangerous-settings",
    "yaml-unsafe-load",
)

REGISTRY_VERSION = "1.0.0"


def build_python_ast_registry() -> dict[str, RuleDefinition]:
    """Return the versioned catalog; do not infer evaluator instrumentation."""
    return {
        rule_id: RuleDefinition(
            rule_id=rule_id,
            rule_version="1.0.0",
            owner="mizan.analyzer.PythonSecurityVisitor",
            language="python",
            scope="python-ast",
            evidence_type="static-ast",
            implementation="src/mizan/analyzer.py",
            evaluator_instrumented=False,
        )
        for rule_id in PYTHON_AST_RULES
    }


def build_python_ast_rule_metrics(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Report emitted findings while keeping uninstrumented execution unknown."""
    registry = build_python_ast_registry()
    emitted: Counter[str] = Counter()
    unregistered: set[str] = set()

    for finding in findings:
        rule_id = finding.get("rule")
        if not isinstance(rule_id, str):
            continue
        if rule_id in registry:
            emitted[rule_id] += 1
        elif finding.get("rule_source") == "python-ast":
            unregistered.add(rule_id)

    instrumented = [
        rule_id for rule_id, definition in registry.items()
        if definition.evaluator_instrumented
    ]
    unknown = len(registry) - len(instrumented)
    return {
        "registry_version": REGISTRY_VERSION,
        "scope": "python-ast",
        "state": "incomplete" if unregistered else "unknown",
        "eligible": None,
        "evaluated": 0,
        "skipped": 0,
        "failed": 0,
        "inapplicable": 0,
        "unknown": unknown,
        "registered_rules": len(registry),
        "instrumented_rules": len(instrumented),
        "findings_emitted": sum(emitted.values()),
        "emitted_by_rule": dict(sorted(emitted.items())),
        "unregistered_emitted_rules": sorted(unregistered),
        "denominator_known": False,
        "limitations": [
            "Catalog membership does not prove applicability.",
            "Finding emission is not evidence that a no-finding evaluation occurred.",
            "Rules without evaluator hooks remain unknown and are excluded from coverage.",
        ],
    }


def validate_python_ast_rule_ids(rule_ids: set[str]) -> None:
    """Fail closed when an AST rule emits an ID absent from the catalog."""
    unknown = sorted(rule_ids - set(build_python_ast_registry()))
    if unknown:
        raise ValueError(
            "Unregistered Python AST rule IDs: " + ", ".join(unknown)
        )
