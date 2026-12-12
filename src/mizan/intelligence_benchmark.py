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

from mizan.corpus_manifest import validate_corpus_manifest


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
    run_output_digests: list[str] | None = None,
    comparators: list[Mapping] | None = None,
    rights_review_manifest: Mapping | None = None,
    corpus_manifest: Mapping | None = None,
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
    # Bind rights approval to every exact corpus item. A free-form status
    # string is metadata, not evidence of per-item review.
    rights_manifest_valid = False
    if isinstance(rights_review_manifest, Mapping):
        manifest_entries = rights_review_manifest.get("entries")
        if (
            rights_review_manifest.get("schema") == "mizan.corpus-rights-review.v1"
            and rights_review_manifest.get("corpus_id") == corpus_id
            and rights_review_manifest.get("corpus_revision") == corpus_revision
            and isinstance(manifest_entries, list)
        ):
            indexed = {}
            for entry in manifest_entries:
                if not isinstance(entry, Mapping):
                    continue
                case_id = entry.get("case_id")
                if not isinstance(case_id, str) or case_id in indexed:
                    indexed = {}
                    break
                indexed[case_id] = entry
            rights_manifest_valid = len(indexed) == len(normalized) and all(
                (entry := indexed.get(case["case_id"])) is not None
                and all(entry.get(key) == case[key] for key in (
                    "source_ref", "commit", "license", "file", "sha256"
                ))
                and entry.get("decision") == "approved"
                and isinstance(entry.get("reviewer"), str) and bool(entry["reviewer"].strip())
                and isinstance(entry.get("review_ref"), str) and bool(entry["review_ref"].strip())
                and isinstance(entry.get("reviewed_at"), str) and bool(entry["reviewed_at"].strip())
                for case in normalized
            )

    # The intake manifest is independently validated and then bound to every
    # scored case. A valid rights status alone cannot substitute for this link.
    corpus_intake = None
    corpus_manifest_valid = False
    if isinstance(corpus_manifest, Mapping):
        try:
            corpus_intake = validate_corpus_manifest(corpus_manifest)
        except (TypeError, ValueError):
            corpus_intake = None
        if (
            corpus_intake is not None
            and corpus_intake["corpus_id"] == corpus_id
            and corpus_intake["revision"] == corpus_revision
            and corpus_intake["sample_count"] == len(normalized)
            and corpus_intake["publication_eligible"]
        ):
            indexed_samples = {}
            for source in corpus_manifest.get("sources", []):
                license_info = source.get("license", {})
                for sample in source.get("samples", []):
                    indexed_samples[sample.get("sample_id")] = (source, license_info, sample)
            corpus_manifest_valid = len(indexed_samples) == len(normalized) and all(
                (record := indexed_samples.get(case["case_id"])) is not None
                and record[0].get("source_url") == case["source_ref"]
                and record[0].get("commit") == case["commit"]
                and record[1].get("identifier") == case["license"]
                and record[2].get("path") == case["file"]
                and record[2].get("sha256") == case["sha256"]
                and record[2].get("language") == case["language"]
                and record[2].get("adjudication", {}).get("expected") is case["expected"]
                and record[2].get("adjudication", {}).get("reviewer") == case["reviewer"]
                and record[2].get("adjudication", {}).get("rationale") == case["rationale"]
                for case in normalized
            )

    case_ids = {case["case_id"] for case in normalized}
    comparator_records = []
    for comparator in comparators or []:
        if not isinstance(comparator, Mapping):
            raise TypeError("comparator records must be objects")
        if not all(isinstance(comparator.get(key), str) and comparator.get(key).strip()
                   for key in ("tool", "version", "ruleset")):
            raise ValueError("each comparator requires tool, version, and ruleset")
        outcomes = comparator.get("outcomes", {})
        if not isinstance(outcomes, Mapping) or not set(outcomes).issubset(case_ids):
            raise ValueError("comparator outcomes must map known case_id values")
        if any(type(value) is not bool for value in outcomes.values()):
            raise ValueError("comparator outcomes must be boolean observations")
        comparator_records.append({
            "tool": comparator["tool"],
            "version": comparator["version"],
            "ruleset": comparator["ruleset"],
            "outcomes": dict(outcomes),
            "interpretation": "comparator_observation_not_ground_truth",
        })

    publishable = (
        rights_review_status == "approved"
        and rights_manifest_valid
        and corpus_manifest_valid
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
        "corpus_intake": corpus_intake,
        "corpus_manifest_valid": corpus_manifest_valid,
        "metrics": _metrics(normalized),
        "by_rule": {key: _metrics(value) for key, value in sorted(by_rule.items())},
        "by_language": {key: _metrics(value) for key, value in sorted(by_language.items())},
        "determinism": {
            "status": determinism,
            "runs": len(digests),
            "output_digests": digests,
        },
        "comparators": comparator_records,
        "publishable": publishable,
        "limitations": [
            "labels_are_case_specific_not_a_universal_accuracy_claim",
            "tool_agreement_is_not_ground_truth",
            "unreviewed_or_reference_only_rights_block_publication",
            "publication_requires_item_bound_rights_review_manifest",
            "publication_requires_exact_case_binding_to_licensed_corpus_manifest",
            "static_detection_does_not_prove_runtime_reachability_or_exploitability",
        ],
    }
    canonical = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    result["report_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return result
