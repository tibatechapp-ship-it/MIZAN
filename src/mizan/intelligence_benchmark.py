"""Rights-gated, denominator-explicit benchmark evaluation for MIZAN.

This module evaluates adjudicated cases and records comparator outputs as
separate observations. Tool agreement is not treated as ground truth.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from typing import Mapping


_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_SHA64 = re.compile(r"^[0-9a-f]{64}$")


def _ratio(numerator: int, denominator: int):
    return None if denominator == 0 else round(numerator / denominator, 6)


def _metrics(cases: list[Mapping]) -> dict:
    tp = sum(item["expected"] is True and item["predicted"] is True for item in cases)
    fp = sum(item["expected"] is False and item["predicted"] is True for item in cases)
    tn = sum(item["expected"] is False and item["predicted"] is False for item in cases)
    fn = sum(item["expected"] is True and item["predicted"] is False for item in cases)
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "f1": _ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
        "denominators": {
            "precision": tp + fp, "recall": tp + fn,
            "false_positive_rate": fp + tn,
            "false_negative_rate": fn + tp,
        },
    }


def evaluate_intelligence_benchmark(
    *,
    corpus_id: str,
    corpus_revision: str,
    engine_revision: str,
    rights_review_status: str,
    cases: list[Mapping],
    labels_independently_reviewed: bool = False,
    run_output_digests: list[str] | None = None,
    comparators: list[Mapping] | None = None,
) -> dict:
    """Evaluate immutable, reviewed expected/predicted labels without tool consensus."""
    if not all(isinstance(value, str) and value.strip() for value in (
        corpus_id, corpus_revision, engine_revision
    )):
        raise ValueError("corpus_id, corpus_revision, and engine_revision are required")
    if not _SHA40.fullmatch(engine_revision):
        raise ValueError("engine_revision must be a full immutable 40-character commit SHA")
    if rights_review_status not in {"approved", "reference_only", "not_reviewed"}:
        raise ValueError("invalid rights_review_status")
    if type(labels_independently_reviewed) is not bool:
        raise ValueError("labels_independently_reviewed must be an explicit boolean")
    if not isinstance(cases, list) or not cases:
        raise ValueError("cases must be a non-empty list")
    required = (
        "case_id", "source_ref", "commit", "license", "file", "sha256",
        "rule_id", "language", "expected", "predicted", "reviewer", "rationale",
    )
    normalized = []
    seen = set()
    for index, case in enumerate(cases):
        if not isinstance(case, Mapping):
            raise TypeError(f"case {index} must be an object")
        missing = [key for key in required if key not in case]
        if missing:
            raise ValueError(f"case {index} is missing: {', '.join(missing)}")
        if not all(isinstance(case[key], str) and case[key].strip() for key in required if key not in {"expected", "predicted"}):
            raise ValueError(f"case {index} has empty or non-string provenance fields")
        if case["case_id"] in seen:
            raise ValueError(f"duplicate case_id: {case['case_id']}")
        seen.add(case["case_id"])
        if not _SHA40.fullmatch(case["commit"]):
            raise ValueError(f"case {case['case_id']} commit must be immutable SHA-1")
        if not _SHA64.fullmatch(case["sha256"]):
            raise ValueError(f"case {case['case_id']} sha256 is malformed")
        if type(case["expected"]) is not bool or type(case["predicted"]) is not bool:
            raise ValueError(f"case {case['case_id']} expected/predicted must be booleans")
        normalized.append(dict(case))

    by_rule = defaultdict(list)
    by_language = defaultdict(list)
    for case in normalized:
        by_rule[case["rule_id"]].append(case)
        by_language[case["language"]].append(case)

    digests = run_output_digests or []
    if not isinstance(digests, list) or any(not isinstance(item, str) or not _SHA64.fullmatch(item) for item in digests):
        raise ValueError("run_output_digests must contain SHA-256 hex digests")
    determinism = (
        "stable" if len(digests) >= 2 and len(set(digests)) == 1
        else "unstable" if len(digests) >= 2
        else "not_assessed"
    )
    if comparators is None:
        comparators = []
    if not isinstance(comparators, list):
        raise TypeError("comparators must be a list")
    case_ids = {case["case_id"] for case in normalized}
    comparator_records = []
    seen_comparators = set()
    for comparator in comparators:
        if not isinstance(comparator, Mapping):
            raise TypeError("comparator records must be objects")
        if not all(isinstance(comparator.get(key), str) and comparator.get(key).strip()
                   for key in ("tool", "version", "ruleset", "corpus_revision", "config_digest")):
            raise ValueError("each comparator requires tool, version, ruleset, corpus_revision, and config_digest")
        if any(comparator[key].lower() in {"latest", "unknown", "unversioned"}
               for key in ("version", "ruleset")):
            raise ValueError("comparator version and ruleset must be pinned")
        if comparator["corpus_revision"] != corpus_revision:
            raise ValueError("comparator corpus_revision must match the benchmark corpus")
        if not _SHA64.fullmatch(comparator["config_digest"]):
            raise ValueError("comparator config_digest must be a SHA-256 hex digest")
        identity = (comparator["tool"], comparator["version"], comparator["ruleset"])
        if identity in seen_comparators:
            raise ValueError("duplicate comparator identity")
        seen_comparators.add(identity)
        outcomes = comparator.get("outcomes")
        if not isinstance(outcomes, Mapping) or set(outcomes) != case_ids:
            raise ValueError("comparator outcomes must cover exactly the benchmark case IDs")
        if any(type(value) is not bool for value in outcomes.values()):
            raise ValueError("comparator outcomes must be explicit booleans")
        comparator_digests = comparator.get("output_digests")
        if (
            not isinstance(comparator_digests, list)
            or len(comparator_digests) < 2
            or any(not isinstance(item, str) or not _SHA64.fullmatch(item)
                   for item in comparator_digests)
            or len(set(comparator_digests)) != 1
        ):
            raise ValueError("comparator requires at least two identical SHA-256 output digests")
        comparator_cases = [
            {"expected": case["expected"], "predicted": outcomes[case["case_id"]]}
            for case in normalized
        ]
        comparator_records.append({
            "tool": comparator["tool"],
            "version": comparator["version"],
            "ruleset": comparator["ruleset"],
            "corpus_revision": comparator["corpus_revision"],
            "config_digest": comparator["config_digest"],
            "case_coverage": len(outcomes),
            "metrics": _metrics(comparator_cases),
            "determinism": "stable",
            "run_count": len(comparator_digests),
            "output_digests": list(comparator_digests),
            "interpretation": "comparator_observation_not_ground_truth",
        })
    comparator_records.sort(key=lambda item: (item["tool"], item["version"], item["ruleset"]))

    publishable = (
        rights_review_status == "approved"
        and labels_independently_reviewed is True
        and determinism == "stable"
    )
    result = {
        "schema": "mizan.intelligence-benchmark.v1",
        "corpus": {
            "id": corpus_id, "revision": corpus_revision,
            "rights_review_status": rights_review_status,
        },
        "engine_revision": engine_revision,
        "case_count": len(normalized),
        "metrics": _metrics(normalized),
        "by_rule": {key: _metrics(value) for key, value in sorted(by_rule.items())},
        "by_language": {key: _metrics(value) for key, value in sorted(by_language.items())},
        "determinism": {
            "status": determinism,
            "runs": len(digests),
            "output_digests": digests,
        },
        "comparators": comparator_records,
        "labels_independently_reviewed": labels_independently_reviewed,
        "comparison_status": "complete" if comparator_records else "not_compared",
        "comparison_publishable": publishable and bool(comparator_records),
        "publishable": publishable,
        "limitations": [
            "labels_are_case_specific_not_a_universal_accuracy_claim",
            "tool_agreement_is_not_ground_truth",
            "unreviewed_or_reference_only_rights_block_publication",
            "static_detection_does_not_prove_runtime_reachability_or_exploitability",
        ],
    }
    canonical = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    result["report_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return result
