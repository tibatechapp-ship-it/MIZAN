"""Versioned, fail-closed loader for MIZAN's security rule registry.

The registry is metadata and measurement input only. A rule is not production
eligible merely because it is present in this file; unassessed fields remain
explicit and block promotion.
"""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from collections.abc import Mapping
from typing import Any

REGISTRY_SCHEMA = "mizan.security-rule-registry.v1"
DEFAULT_REGISTRY_PATH = (
    Path(__file__).resolve().parent / "data" / "security_rule_registry.v1.json"
)
MAX_REGISTRY_BYTES = 2 * 1024 * 1024
_RULE_ID = re.compile(r"^[a-z0-9][a-z0-9-]+$")
_CWE_ID = re.compile(r"^CWE-[0-9]+$")
_CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


class RuleRegistryError(ValueError):
    """Raised when the rule registry is malformed or exceeds its limits."""


def _freeze_json(value: Any) -> Any:
    """Recursively freeze validated JSON so callers cannot mutate registry state."""
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_json(item) for item in value)
    return value


@dataclass(frozen=True)
class RuleRegistry:
    registry_version: str
    rules: tuple[Mapping[str, Any], ...]

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return tuple(rule["rule_id"] for rule in self.rules)

    @property
    def benchmark_rule_ids(self) -> tuple[str, ...]:
        return tuple(
            rule["rule_id"]
            for rule in self.rules
            if rule["measurement_scope"] == "golden-25"
        )

    @property
    def production_eligible_ids(self) -> tuple[str, ...]:
        return tuple(
            rule["rule_id"] for rule in self.rules if rule["production_eligible"]
        )

    def get(self, rule_id: str) -> Mapping[str, Any]:
        for rule in self.rules:
            if rule["rule_id"] == rule_id:
                return rule
        raise KeyError(rule_id)


def _require_mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RuleRegistryError(f"{name} must be an object")
    return value


def _require_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuleRegistryError(f"{name} must be a non-empty string")
    return value


def _reject_unknown_keys(
    value: dict[str, Any], allowed: set[str], name: str
) -> None:
    unknown = sorted(value.keys() - allowed)
    if unknown:
        raise RuleRegistryError(
            f"{name} contains unsupported fields: {', '.join(unknown)}"
        )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RuleRegistryError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def validate_rule_registry(payload: Any) -> RuleRegistry:
    root = _require_mapping(payload, "registry")
    _reject_unknown_keys(
        root, {"schema", "registry_version", "status", "rules"}, "registry"
    )
    if root.get("schema") != REGISTRY_SCHEMA:
        raise RuleRegistryError("unsupported rule registry schema")
    version = _require_text(root.get("registry_version"), "registry_version")
    if root.get("status") not in {"foundation_not_production_ready", "reviewed"}:
        raise RuleRegistryError("invalid registry status")
    raw_rules = root.get("rules")
    if not isinstance(raw_rules, list):
        raise RuleRegistryError("rules must be an array")

    required = {
        "rule_id", "version", "family", "emitter", "implementation",
        "test_paths", "measurement_scope", "cwe", "cve", "severity",
        "confidence", "evidence", "detection", "false_positive_tests", "remediation",
        "regression_tests", "provenance", "production_eligible",
    }
    seen: set[str] = set()
    validated: list[dict[str, Any]] = []
    for index, item in enumerate(raw_rules):
        rule = _require_mapping(item, f"rules[{index}]")
        _reject_unknown_keys(rule, required, f"rules[{index}]")
        missing = sorted(required - rule.keys())
        if missing:
            raise RuleRegistryError(
                f"rules[{index}] missing required fields: {', '.join(missing)}"
            )
        rule_id = _require_text(rule["rule_id"], f"rules[{index}].rule_id")
        if not _RULE_ID.fullmatch(rule_id):
            raise RuleRegistryError(f"{rule_id}: invalid rule_id")
        if rule_id in seen:
            raise RuleRegistryError(f"duplicate rule_id: {rule_id}")
        seen.add(rule_id)

        for field in ("version", "family", "emitter", "implementation"):
            _require_text(rule[field], f"{rule_id}.{field}")
        if rule["measurement_scope"] not in {"golden-25", "targeted-only"}:
            raise RuleRegistryError(f"{rule_id}: invalid measurement_scope")
        for field in ("test_paths", "regression_tests"):
            values = rule[field]
            if not isinstance(values, list) or any(
                not isinstance(value, str) or not value.strip() for value in values
            ):
                raise RuleRegistryError(f"{rule_id}.{field} must be an array of paths")

        for field in ("cwe", "cve", "severity", "confidence"):
            assessment = _require_mapping(rule[field], f"{rule_id}.{field}")
            _reject_unknown_keys(
                assessment, {"status", "value", "values"}, f"{rule_id}.{field}"
            )
            status = _require_text(
                assessment.get("status"), f"{rule_id}.{field}.status"
            )
            if status not in {
                "not_mapped", "mapped", "not_applicable", "not_assessed",
                "assessed", "implementation_mapped", "reviewed",
            }:
                raise RuleRegistryError(
                    f"{rule_id}.{field}: invalid assessment status"
                )
            if "values" in assessment and (
                not isinstance(assessment["values"], list)
                or any(not isinstance(value, str) or not value.strip()
                       for value in assessment["values"])
                or len(set(assessment["values"])) != len(assessment["values"])
            ):
                raise RuleRegistryError(
                    f"{rule_id}.{field}.values must contain unique non-empty strings"
                )
        evidence = _require_mapping(rule["evidence"], f"{rule_id}.evidence")
        _reject_unknown_keys(
            evidence, {"status", "fields", "limitations"}, f"{rule_id}.evidence"
        )
        _require_text(evidence.get("status"), f"{rule_id}.evidence.status")
        _require_text(evidence.get("limitations"), f"{rule_id}.evidence.limitations")
        if not isinstance(evidence.get("fields"), list) or any(
            not isinstance(value, str) or not value.strip()
            for value in evidence["fields"]
        ):
            raise RuleRegistryError(f"{rule_id}.evidence.fields must be an array of strings")
        detection = _require_mapping(rule["detection"], f"{rule_id}.detection")
        _reject_unknown_keys(
            detection,
            {"status", "mode", "implementation", "inference_limits"},
            f"{rule_id}.detection",
        )
        for field in ("status", "mode", "implementation", "inference_limits"):
            _require_text(detection.get(field), f"{rule_id}.detection.{field}")
        fp_tests = _require_mapping(
            rule["false_positive_tests"], f"{rule_id}.false_positive_tests"
        )
        _reject_unknown_keys(
            fp_tests, {"status", "paths"}, f"{rule_id}.false_positive_tests"
        )
        _require_text(fp_tests.get("status"), f"{rule_id}.false_positive_tests.status")
        if not isinstance(fp_tests.get("paths"), list) or any(
            not isinstance(value, str) or not value.strip()
            for value in fp_tests["paths"]
        ):
            raise RuleRegistryError(
                f"{rule_id}.false_positive_tests.paths must be an array of non-empty paths"
            )
        remediation = _require_mapping(rule["remediation"], f"{rule_id}.remediation")
        _reject_unknown_keys(
            remediation, {"status", "guidance"}, f"{rule_id}.remediation"
        )
        _require_text(remediation.get("status"), f"{rule_id}.remediation.status")
        if "guidance" not in remediation:
            raise RuleRegistryError(f"{rule_id}.remediation.guidance is required")
        if remediation["guidance"] is not None and not isinstance(
            remediation["guidance"], str
        ):
            raise RuleRegistryError(f"{rule_id}.remediation.guidance must be text or null")
        provenance = _require_mapping(rule["provenance"], f"{rule_id}.provenance")
        _reject_unknown_keys(
            provenance,
            {"kind", "source_path", "license_status", "review_status"},
            f"{rule_id}.provenance",
        )
        for field in ("kind", "source_path", "license_status", "review_status"):
            _require_text(provenance.get(field), f"{rule_id}.provenance.{field}")
        if not isinstance(rule["production_eligible"], bool):
            raise RuleRegistryError(f"{rule_id}.production_eligible must be boolean")

        for field, pattern in (("cwe", _CWE_ID), ("cve", _CVE_ID)):
            assessment = rule[field]
            status = assessment["status"]
            values = assessment.get("values", [])
            if status in {"not_mapped", "not_applicable"}:
                if values:
                    raise RuleRegistryError(f"{rule_id}.{field}: {status} requires empty values")
            elif status == "mapped":
                if not values or any(not pattern.fullmatch(value) for value in values):
                    raise RuleRegistryError(f"{rule_id}.{field}: mapped values must be valid identifiers")
            else:
                raise RuleRegistryError(f"{rule_id}.{field}: invalid mapping status")

        if rule["production_eligible"]:
            raise RuleRegistryError(
                f"{rule_id}: v1 cannot promote rules without an independent, "
                "revision-bound review attestation"
            )

        validated.append(rule)

    return RuleRegistry(version, tuple(_freeze_json(rule) for rule in validated))


def load_rule_registry(
    path: Path | str = DEFAULT_REGISTRY_PATH,
    *,
    max_bytes: int = MAX_REGISTRY_BYTES,
) -> RuleRegistry:
    """Read and validate the registry with a hard byte cap and no symlinks."""
    if (
        not isinstance(max_bytes, int)
        or isinstance(max_bytes, bool)
        or max_bytes <= 0
    ):
        raise RuleRegistryError("max_bytes must be a positive integer")
    source = Path(path)
    if source.is_symlink():
        raise RuleRegistryError("rule registry must not be a symlink")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(source, flags)
    except OSError as exc:
        raise RuleRegistryError(f"cannot open rule registry: {type(exc).__name__}") from exc
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise RuleRegistryError("rule registry must be a regular file")
        if before.st_size > max_bytes:
            raise RuleRegistryError("rule registry exceeds max_bytes")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(max_bytes + 1)
        after = os.fstat(fd)
        if len(raw) > max_bytes or after.st_size > max_bytes:
            raise RuleRegistryError("rule registry exceeds max_bytes")
        before_identity = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        )
        after_identity = (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        )
        if before_identity != after_identity or len(raw) != after.st_size:
            raise RuleRegistryError("rule registry changed while reading")
    finally:
        os.close(fd)
    try:
        payload = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise RuleRegistryError("rule registry is not valid bounded UTF-8 JSON") from exc
    return validate_rule_registry(payload)
