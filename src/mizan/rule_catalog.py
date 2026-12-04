"""Auditable identities for MIZAN's source-code security rules.

This is the canonical registry for the 34 security rule identities emitted by
the source analyzer path. It deliberately does not invent CWE, severity, or
confidence metadata; those remain owned by the detector and audited mappings.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleDefinition:
    """Traceability metadata for one source-code security rule."""

    rule_id: str
    family: str
    emitter: str
    implementation: str
    test_paths: tuple[str, ...]
    measurement_scope: str


_GOLDEN_TESTS = (
    "tests/rules/test_rule_positive.py",
    "tests/rules/test_rule_negative.py",
)
_BANDIT_TESTS = ("tests/test_bandit_parity.py",)
_NONPYTHON_TESTS = ("tests/rules/test_nonpython_golden.py",)


AI_DANGEROUS_DESERIALIZATION_RULE_ID = "ai-dangerous-deserialization"
UNAUTHORIZED_OBJECT_ACCESS_RULE_ID = "unauthorized-object-access-candidate"


def _plugin_rule(
    rule_id: str,
    family: str,
    *,
    golden: bool = False,
    extra_tests: tuple[str, ...] = (),
) -> RuleDefinition:
    tests = (_GOLDEN_TESTS if golden else _BANDIT_TESTS) + extra_tests
    return RuleDefinition(
        rule_id=rule_id,
        family=family,
        emitter="plugin:security",
        implementation="src/mizan/analyzer.py",
        test_paths=tests,
        measurement_scope=(
            "golden-25" if golden else "targeted-only"
        ),
    )


RULE_CATALOG = (
    _plugin_rule("dynamic-execution", "dynamic-code-execution", golden=True,
                 extra_tests=_NONPYTHON_TESTS),
    _plugin_rule("process-execution", "command-execution", golden=True),
    _plugin_rule("shell-true", "command-execution", golden=True),
    _plugin_rule("hardcoded-secret-candidate", "secrets", golden=True,
                 extra_tests=_NONPYTHON_TESTS),
    _plugin_rule("unsafe-deserialization", "unsafe-deserialization",
                 golden=True),
    _plugin_rule("yaml-unsafe-load", "unsafe-deserialization", golden=True),
    _plugin_rule("sql-injection", "injection", golden=True),
    _plugin_rule("path-traversal", "filesystem-boundary", golden=True),
    _plugin_rule("weak-crypto", "cryptography", golden=True),
    _plugin_rule("tls-verification-disabled", "transport-security",
                 golden=True),
    _plugin_rule("ssl-unverified-context", "transport-security", golden=True),
    _plugin_rule("request-without-timeout", "network-resilience", golden=True),
    _plugin_rule("torch-unsafe-load", "unsafe-deserialization", golden=True),
    _plugin_rule("hf-trust-remote-code", "ai-supply-chain", golden=True),
    _plugin_rule("jinja2-autoescape-false", "output-encoding", golden=True),
    _plugin_rule("django-mark-safe", "output-encoding", golden=True),
    _plugin_rule("tarfile-extractall", "archive-extraction", golden=True),
    _plugin_rule("hardcoded-tmp-path", "filesystem-boundary", golden=True),
    _plugin_rule("hardcoded-bind-all-interfaces", "network-exposure"),
    _plugin_rule("flask-debug-enabled", "unsafe-configuration"),
    _plugin_rule("paramiko-exec-command", "remote-command-execution"),
    _plugin_rule("telnetlib-import", "insecure-protocol"),
    _plugin_rule("ftplib-import", "insecure-protocol"),
    _plugin_rule("ssl-insecure-version", "transport-security"),
    _plugin_rule("hf-unpinned-download", "ai-supply-chain"),
    _plugin_rule("weak-crypto-key-size", "cryptography"),
    _plugin_rule("bidi-override-chars", "source-integrity",
                 extra_tests=_NONPYTHON_TESTS),
    _plugin_rule("xml-external-entity-parser", "xml-security", golden=True),
    _plugin_rule("xml-parser-dangerous-settings", "xml-security", golden=True),
    _plugin_rule("untrusted-proxy-header-trust", "trust-boundary",
                 golden=True),
    _plugin_rule("request-to-sql", "injection", golden=True),
    _plugin_rule("input-to-subprocess", "command-execution", golden=True),
    RuleDefinition(
        rule_id=AI_DANGEROUS_DESERIALIZATION_RULE_ID,
        family="ai-supply-chain",
        emitter="analyzer:AST",
        implementation="src/mizan/analyzer.py",
        test_paths=_GOLDEN_TESTS,
        measurement_scope="golden-25",
    ),
    RuleDefinition(
        rule_id=UNAUTHORIZED_OBJECT_ACCESS_RULE_ID,
        family="authorization-boundary",
        emitter="authorization:AST",
        implementation="src/mizan/authz.py",
        test_paths=_GOLDEN_TESTS + ("tests/test_authz_gate.py",),
        measurement_scope="golden-25",
    ),
)

RULES_BY_ID = {rule.rule_id: rule for rule in RULE_CATALOG}
SECURITY_RULE_IDS = tuple(rule.rule_id for rule in RULE_CATALOG)
SECURITY_PLUGIN_RULE_IDS = tuple(
    rule.rule_id
    for rule in RULE_CATALOG
    if rule.emitter == "plugin:security"
)
GOLDEN_BENCHMARK_RULE_IDS = tuple(
    rule.rule_id
    for rule in RULE_CATALOG
    if rule.measurement_scope == "golden-25"
)

def get_rule_definition(rule_id: str) -> RuleDefinition:
    """Return one registered source-code security rule or raise KeyError."""
    return RULES_BY_ID[rule_id]


@dataclass(frozen=True)
class SubsystemSignalDefinition:
    """Identity and provenance for non-source subsystem outputs."""

    signal_id: str
    signal_kind: str
    engine: str
    implementation: str
    test_paths: tuple[str, ...]


CI_FINDING_RULES = (
    SubsystemSignalDefinition("ci-file-read-error", "scanner-finding", "ci", "src/mizan/ci_scanner.py", ("tests/test_ci_scanner.py", "tests/test_catalog_signal_contracts.py")),
    SubsystemSignalDefinition("invalid-yaml", "scanner-finding", "ci", "src/mizan/ci_scanner.py", ("tests/test_ci_scanner.py",)),
    SubsystemSignalDefinition("excessive-permissions", "scanner-finding", "ci", "src/mizan/ci_scanner.py", ("tests/test_ci_scanner.py",)),
    SubsystemSignalDefinition("pull-request-target", "scanner-finding", "ci", "src/mizan/ci_scanner.py", ("tests/test_ci_scanner.py",)),
    SubsystemSignalDefinition("persisted-git-credentials", "scanner-finding", "ci", "src/mizan/ci_scanner.py", ("tests/test_ci_scanner.py", "tests/test_catalog_signal_contracts.py")),
    SubsystemSignalDefinition("continue-on-error", "scanner-finding", "ci", "src/mizan/ci_scanner.py", ("tests/test_ci_scanner.py", "tests/test_catalog_signal_contracts.py")),
    SubsystemSignalDefinition("unpinned-action", "scanner-finding", "ci", "src/mizan/ci_scanner.py", ("tests/test_ci_scanner.py",)),
)

REPO_HEALTH_CHECKS = (
    SubsystemSignalDefinition("token-permissions", "posture-check", "repo-health", "src/mizan/repo_health.py", ("tests/test_repo_health.py",)),
    SubsystemSignalDefinition("write-all-permissions", "posture-check", "repo-health", "src/mizan/repo_health.py", ("tests/test_repo_health.py",)),
    SubsystemSignalDefinition("actions-pinned", "posture-check", "repo-health", "src/mizan/repo_health.py", ("tests/test_repo_health.py",)),
    SubsystemSignalDefinition("dangerous-checkout", "posture-check", "repo-health", "src/mizan/repo_health.py", ("tests/test_repo_health.py",)),
    SubsystemSignalDefinition("ci-tests-present", "posture-check", "repo-health", "src/mizan/repo_health.py", ("tests/test_repo_health.py",)),
    SubsystemSignalDefinition("sast-present", "posture-check", "repo-health", "src/mizan/repo_health.py", ("tests/test_repo_health.py",)),
    SubsystemSignalDefinition("security-policy", "posture-check", "repo-health", "src/mizan/repo_health.py", ("tests/test_repo_health.py",)),
    SubsystemSignalDefinition("dependabot-config", "posture-check", "repo-health", "src/mizan/repo_health.py", ("tests/test_repo_health.py",)),
    SubsystemSignalDefinition("codeowners", "posture-check", "repo-health", "src/mizan/repo_health.py", ("tests/test_repo_health.py",)),
    SubsystemSignalDefinition("license", "posture-check", "repo-health", "src/mizan/repo_health.py", ("tests/test_repo_health.py",)),
)

DEPENDENCY_FINDING_RULES = (
    SubsystemSignalDefinition("manifest-lockfile-missing", "inventory-finding", "dependency", "src/mizan/dependency_scanner.py", ("tests/test_dependency_scanner.py", "tests/test_dependency_intelligence.py", "tests/test_catalog_signal_contracts.py")),
    SubsystemSignalDefinition("manifest-lockfile-ambiguous", "inventory-finding", "dependency", "src/mizan/dependency_scanner.py", ("tests/test_dependency_scanner.py", "tests/test_dependency_intelligence.py", "tests/test_catalog_signal_contracts.py")),
    SubsystemSignalDefinition("manifest-lockfile-conflict", "inventory-finding", "dependency", "src/mizan/dependency_scanner.py", ("tests/test_dependency_scanner.py", "tests/test_dependency_intelligence.py", "tests/test_catalog_signal_contracts.py")),
    SubsystemSignalDefinition("manifest-too-large", "inventory-finding", "dependency", "src/mizan/dependency_scanner.py", ("tests/test_dependency_scanner.py", "tests/test_dependency_intelligence.py", "tests/test_catalog_signal_contracts.py")),
    SubsystemSignalDefinition("invalid-dependency-manifest", "inventory-finding", "dependency", "src/mizan/dependency_scanner.py", ("tests/test_dependency_scanner.py", "tests/test_dependency_intelligence.py", "tests/test_catalog_signal_contracts.py")),
)

CI_FINDING_RULE_IDS = tuple(item.signal_id for item in CI_FINDING_RULES)
REPO_HEALTH_CHECK_IDS = tuple(item.signal_id for item in REPO_HEALTH_CHECKS)
DEPENDENCY_FINDING_RULE_IDS = tuple(item.signal_id for item in DEPENDENCY_FINDING_RULES)


# Stable output-contract identifiers (not detector rules).
DEPENDENCY_ADVISORY_SCHEMA_ID = "dependency-advisory.v1"
MIZAN_SBOM_SCHEMA_ID = "mizan-sbom.v1"
OSV_FINDING_ID_PREFIX = "osv-"
