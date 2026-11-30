"""Wave 7-J-4: the MITRE ATLAS AI-threat reference layer over MIZAN findings.

The ATLAS license gate measured OPEN on 2026-11-30: the LICENSE file in
mitre-atlas/atlas-data (the ATLAS data repository itself) states Apache-2.0
verbatim ("Copyright 2021-2026 MITRE ... Licensed under the Apache License,
Version 2.0"), and the companion repositories atlas-navigator-data,
atlas-website, and ai-risk-database carry the same measured verdict —
which turns the yellow verdict of the 7-J research (website footer only)
into green-with-attribution and opens this wave per its recorded
acceptance criterion ("verify every component's license first — no
derivative ingestion before it").

Doctrine encoded here (measured 2026-11-30, never guessed):

  * Every mapping carries its provenance verbatim — ``source``,
    ``license``, ``fetched_at`` — so no display layer can strip it.
  * The technique metadata is pinned to ONE upstream snapshot
    (mitre-atlas/atlas-data release v2026.11, asset stix-atlas.json,
    SHA-256 recorded below) and re-verified live by
    scripts/measure_7j4_atlas_snapshot.py — the pinned-snapshot-with-
    evidence acceptance criterion.
  * The mapping surface is the AI/ML threat slice only: rules whose
    vulnerable pattern exposes an AI system to an ATLAS technique are
    mapped; every other security rule is recorded with ``technique=None``
    and the explicit non-AI-surface reason — a missing mapping is
    published, never invented. The categorical techniques for those
    rules are already served by the ATT&CK Enterprise layer (7-J-2).
  * Official countermeasures come from ATLAS's OWN ``mitigates``
    relationships inside the same pinned bundle (zero hand-curation),
    resolved per mapped technique — the D3FEND pattern applied to the
    ATLAS data.
  * Display only: no new detection rules are added (the FP-gate rule
    set is unchanged), no compliance or protection is claimed, and the
    mapping never feeds blocking decisions — reference data behind the
    plan's red lines.
"""

from mizan.plugins import PLUGINS

SCHEMA = "mizan.atlas-reference.v1"

# The pinned upstream snapshot (measured live 2026-11-30): one release,
# one asset, one checksum — any drift is a named finding, never a
# silent refetch.
ATLAS_SNAPSHOT = {
    "repo": "mitre-atlas/atlas-data",
    "tag": "v2026.11",
    "asset": "stix-atlas.json",
    "source_url": ("https://github.com/mitre-atlas/atlas-data/releases/"
                   "download/v2026.11/stix-atlas.json"),
    "upstream_sha256": ("ca6374bf2872b9869239bb6d0b75090d0cdd5e76dfb11338"
                        "cab12523d86af3e4"),
    "upstream_bytes": 1732828,
    "upstream_objects": 2030,
    "fetched_at": "2026-11-30",
    "license": ("Apache-2.0 — the LICENSE file in mitre-atlas/atlas-data "
                "states \"Licensed under the Apache License, Version 2.0\" "
                "with \"Copyright 2021-2026 MITRE\", measured live on "
                "2026-11-30; ATT&CK content inside ATLAS artifacts is "
                "governed by the ATT&CK Terms of Use with attribution "
                "(reproduced in NOTICE.md)"),
    "attribution": "NOTICE.md (root), MITRE ATLAS section",
}

_SOURCE = ("MITRE ATLAS, "
           + ATLAS_SNAPSHOT["tag"] + " (pinned snapshot, "
           + ATLAS_SNAPSHOT["fetched_at"] + ")")
_LICENSE = ATLAS_SNAPSHOT["license"]
_FETCHED_AT = ATLAS_SNAPSHOT["fetched_at"]

# Technique metadata extracted verbatim from the pinned snapshot; the
# drift script re-measures all fields live against the same release.
ATLAS_TECHNIQUES = {
    "AML.T0010.003": {
        "name": "Model Repository",
        "tactics": ["initial-access"],
        "url": "https://atlas.mitre.org/techniques/AML.T0010.003",
    },
    "AML.T0011.000": {
        "name": "Unsafe AI Artifacts",
        "tactics": ["execution"],
        "url": "https://atlas.mitre.org/techniques/AML.T0011.000",
    },
    "AML.T0012": {
        "name": "Valid Accounts",
        "tactics": ["initial-access", "privilege-escalation",
                    "lateral-movement"],
        "url": "https://atlas.mitre.org/techniques/AML.T0012",
    },
}

# Official ATLAS mitigations (course-of-action objects) resolved from the
# pinned bundle's own ``mitigates`` relationships — zero hand-curation.
ATLAS_MITIGATIONS = {
    "AML.M0005": {
        "name": "Control Access to AI Models and Data at Rest",
        "url": "https://atlas.mitre.org/mitigations/AML.M0005",
    },
    "AML.M0008": {
        "name": "Validate AI Model",
        "url": "https://atlas.mitre.org/mitigations/AML.M0008",
    },
    "AML.M0011": {
        "name": "Restrict Library Loading",
        "url": "https://atlas.mitre.org/mitigations/AML.M0011",
    },
    "AML.M0013": {
        "name": "Code Signing",
        "url": "https://atlas.mitre.org/mitigations/AML.M0013",
    },
    "AML.M0014": {
        "name": "Verify AI Artifacts",
        "url": "https://atlas.mitre.org/mitigations/AML.M0014",
    },
    "AML.M0016": {
        "name": "Vulnerability Scanning",
        "url": "https://atlas.mitre.org/mitigations/AML.M0016",
    },
    "AML.M0017": {
        "name": "AI Model Distribution Methods",
        "url": "https://atlas.mitre.org/mitigations/AML.M0017",
    },
    "AML.M0018": {
        "name": "User Training",
        "url": "https://atlas.mitre.org/mitigations/AML.M0018",
    },
    "AML.M0019": {
        "name": "Control Access to AI Models and Data in Production",
        "url": "https://atlas.mitre.org/mitigations/AML.M0019",
    },
    "AML.M0023": {
        "name": "Maintain an AI Bill of Materials",
        "url": "https://atlas.mitre.org/mitigations/AML.M0023",
    },
    "AML.M0035": {
        "name": "AI Red Team",
        "url": "https://atlas.mitre.org/mitigations/AML.M0035",
    },
    "AML.M0042": {
        "name": "Threat Intelligence Program",
        "url": "https://atlas.mitre.org/mitigations/AML.M0042",
    },
    "AML.M0043": {
        "name": "AI Agent External Resource Lifecycle Management",
        "url": "https://atlas.mitre.org/mitigations/AML.M0043",
    },
}

# technique_id -> official mitigation ids (measured from the pinned
# bundle relationships: T0011.000 -> 5, T0010.003 -> 8, T0012 -> 3).
_TECHNIQUE_MITIGATION_IDS = {
    "AML.T0010.003": ["AML.M0005", "AML.M0008", "AML.M0013", "AML.M0014",
                      "AML.M0017", "AML.M0023", "AML.M0035", "AML.M0042"],
    "AML.T0011.000": ["AML.M0011", "AML.M0013", "AML.M0014", "AML.M0016",
                      "AML.M0018"],
    "AML.T0012": ["AML.M0005", "AML.M0019", "AML.M0043"],
}

_NON_AI_REASON = (
    "non-AI surface — the ATLAS layer records AI/ML-specific threat "
    "techniques only; the categorical technique for this rule is served "
    "by the ATT&CK Enterprise layer (wave 7-J-2)")


def _mapping(rule_id, technique_id, rationale, caveat=None):
    """Build one provenance-complete mapping record."""
    record = {
        "rule_id": rule_id,
        "technique_id": technique_id,
        "relationship": "vulnerable-pattern-for",
        "rationale": rationale,
        "caveat": caveat,
        "source": _SOURCE,
        "license": _LICENSE,
        "fetched_at": _FETCHED_AT,
    }
    if technique_id is None:
        record["relationship"] = "no-ai-surface-technique-recorded"
        record["technique_name"] = None
        record["technique_tactics"] = None
        record["technique_url"] = None
    else:
        tech = ATLAS_TECHNIQUES[technique_id]
        record["technique_name"] = tech["name"]
        record["technique_tactics"] = list(tech["tactics"])
        record["technique_url"] = tech["url"]
    return record


# The AI-threat categorical layer (34 records: the 32 security-plugin
# rules + the two analyzer-emitted rules of waves 7-G and 7.5). Only the
# AI/ML slice maps to an ATLAS technique; the rest are recorded with the
# explicit non-AI-surface reason — published, never invented.
ATLAS_MAPPING = (
    _mapping("dynamic-execution", None, _NON_AI_REASON),
    _mapping("process-execution", None, _NON_AI_REASON),
    _mapping("shell-true", None, _NON_AI_REASON),
    _mapping("hardcoded-secret-candidate", "AML.T0012",
             "leaked provider credentials are valid accounts into the "
             "AI platform",
             caveat="applies when the credential is an AI-provider key; "
                    "generic secrets are served by the ATT&CK layer "
                    "(T1552.001)"),
    _mapping("unsafe-deserialization", None, _NON_AI_REASON),
    _mapping("yaml-unsafe-load", None, _NON_AI_REASON),
    _mapping("sql-injection", None, _NON_AI_REASON),
    _mapping("request-to-sql", None, _NON_AI_REASON),
    _mapping("path-traversal", None, _NON_AI_REASON),
    _mapping("tarfile-extractall", None, _NON_AI_REASON),
    _mapping("jinja2-autoescape-false", None, _NON_AI_REASON),
    _mapping("django-mark-safe", None, _NON_AI_REASON),
    _mapping("xml-external-entity-parser", None, _NON_AI_REASON),
    _mapping("xml-parser-dangerous-settings", None, _NON_AI_REASON),
    _mapping("untrusted-proxy-header-trust", None, _NON_AI_REASON),
    _mapping("unauthorized-object-access-candidate", None, _NON_AI_REASON),
    _mapping("flask-debug-enabled", None, _NON_AI_REASON),
    _mapping("torch-unsafe-load", "AML.T0011.000",
             "weights=True-by-default pickle loading executes the "
             "untrusted AI artifact at load time",
             caveat="categorical, exposure-agnostic"),
    _mapping("hf-trust-remote-code", "AML.T0010.003",
             "remote-code-trust model repositories deliver executable "
             "code through the model repository channel",
             caveat="categorical, exposure-agnostic"),
    _mapping("hf-unpinned-download", "AML.T0010.003",
             "unpinned upstream model references enable substitution of "
             "the artifact delivered from the model repository"),
    _mapping("hardcoded-bind-all-interfaces", None, _NON_AI_REASON),
    _mapping("weak-crypto", None, _NON_AI_REASON),
    _mapping("weak-crypto-key-size", None, _NON_AI_REASON),
    _mapping("ssl-unverified-context", None, _NON_AI_REASON),
    _mapping("tls-verification-disabled", None, _NON_AI_REASON),
    _mapping("ssl-insecure-version", None, _NON_AI_REASON),
    _mapping("telnetlib-import", None, _NON_AI_REASON),
    _mapping("ftplib-import", None, _NON_AI_REASON),
    _mapping("paramiko-exec-command", None, _NON_AI_REASON),
    _mapping("input-to-subprocess", None, _NON_AI_REASON),
    _mapping("ai-dangerous-deserialization", "AML.T0011.000",
             "LangChain dangerous-deserialization flag executes "
             "attacker-controlled serialized AI artifacts",
             caveat="categorical, exposure-agnostic"),
    _mapping("request-without-timeout", None, _NON_AI_REASON),
    _mapping("hardcoded-tmp-path", None, _NON_AI_REASON),
    _mapping("bidi-override-chars", None, _NON_AI_REASON),
)

_MAPPING_BY_RULE = {m["rule_id"]: m for m in ATLAS_MAPPING}


def _security_rule_ids():
    """Collect the registered security-plugin rule ids."""
    ids = set()
    for plugin in PLUGINS:
        if plugin.category == "security":
            ids.update(plugin.rules)
    return ids


# The two analyzer-emitted rules of waves 7-G and 7.5 (same measured
# registry gap as the ATT&CK layer — recorded, not silently fixed).
ANALYZER_EMITTED_EXTRA = ("ai-dangerous-deserialization",
                          "unauthorized-object-access-candidate")


def atlas_reference_for_rule(rule_id):
    """Return the provenance-complete mapping record for one rule id.

    Returns None for rule ids outside the mapped surface (quality
    rules, plugin ids) — the caller decides how to display that,
    and nothing here invents an ATLAS technique for an unmapped rule.
    """
    return _MAPPING_BY_RULE.get(str(rule_id).strip())


def countermeasures_for_rule(rule_id):
    """Return the official ATLAS mitigations for one rule's technique.

    The mitigations come from ATLAS's own ``mitigates`` relationships
    in the pinned bundle — never guessed. Rules recorded without an
    AI-surface technique and unknown rule ids serve ``mapped: False``
    with their reason and zero mitigations.
    """
    record = _MAPPING_BY_RULE.get(str(rule_id).strip())
    if record is None:
        return {
            "schema": SCHEMA,
            "mapped": False,
            "reason": "no AI-surface mapping recorded for this rule id",
            "source": _SOURCE,
            "license": _LICENSE,
            "fetched_at": _FETCHED_AT,
            "mitigations": [],
        }
    if record["technique_id"] is None:
        return {
            "schema": SCHEMA,
            "mapped": False,
            "reason": record["rationale"],
            "source": record["source"],
            "license": record["license"],
            "fetched_at": record["fetched_at"],
            "mitigations": [],
        }
    mitigations = []
    for mid in _TECHNIQUE_MITIGATION_IDS[record["technique_id"]]:
        meta = ATLAS_MITIGATIONS[mid]
        mitigations.append({
            "mitigation_id": mid,
            "name": meta["name"],
            "url": meta["url"],
            "technique_id": record["technique_id"],
            "source": _SOURCE,
            "license": _LICENSE,
            "fetched_at": _FETCHED_AT,
        })
    return {
        "schema": SCHEMA,
        "mapped": True,
        "technique_id": record["technique_id"],
        "technique_name": record["technique_name"],
        "mitigations": mitigations,
        "source": _SOURCE,
        "license": _LICENSE,
        "fetched_at": _FETCHED_AT,
    }


def attach_atlas_reference(findings):
    """Attach the AI-threat ATLAS reference to each finding.

    Read-only enrichment: every finding gets an additive ``atlas_ref``
    field — AI-surface rules carry the full provenance record; rules
    recorded without an AI-surface technique carry ``mapped: False``
    with the explicit reason; unmapped rule ids carry ``mapped: False``
    with ``no AI-surface mapping recorded`` — never a guessed
    technique. The original finding dicts are not mutated.
    """
    enriched = []
    for finding in findings:
        record = _MAPPING_BY_RULE.get(str(finding.get("rule_id", "")))
        if record is not None:
            if record["technique_id"] is None:
                atlas_ref = {
                    "schema": SCHEMA,
                    "mapped": False,
                    "reason": record["rationale"],
                    "source": record["source"],
                    "license": record["license"],
                    "fetched_at": record["fetched_at"],
                }
            else:
                atlas_ref = {
                    "schema": SCHEMA,
                    "mapped": True,
                    "technique_id": record["technique_id"],
                    "technique_name": record["technique_name"],
                    "technique_tactics": record["technique_tactics"],
                    "technique_url": record["technique_url"],
                    "relationship": record["relationship"],
                    "rationale": record["rationale"],
                    "caveat": record["caveat"],
                    "source": record["source"],
                    "license": record["license"],
                    "fetched_at": record["fetched_at"],
                }
        else:
            atlas_ref = {
                "schema": SCHEMA,
                "mapped": False,
                "reason": "no AI-surface mapping recorded for this "
                          "rule id",
                "source": _SOURCE,
                "license": _LICENSE,
                "fetched_at": _FETCHED_AT,
            }
        enriched.append(dict(finding, atlas_ref=atlas_ref))
    return enriched


def mapping_surface():
    """Summarize the mapping surface for reports and tests."""
    security = _security_rule_ids()
    return {
        "schema": SCHEMA,
        "snapshot": dict(ATLAS_SNAPSHOT),
        "technique_count": len(ATLAS_TECHNIQUES),
        "mitigation_count": len(ATLAS_MITIGATIONS),
        "mapping_count": len(ATLAS_MAPPING),
        "mapped": sum(1 for m in ATLAS_MAPPING
                      if m["technique_id"] is not None),
        "recorded_without_technique": sum(
            1 for m in ATLAS_MAPPING if m["technique_id"] is None),
        "registry_gap": [r for r in ANALYZER_EMITTED_EXTRA
                         if r not in security],
        "every_mapping_has_provenance": all(
            m["source"] and m["license"] and m["fetched_at"]
            for m in ATLAS_MAPPING),
        "every_technique_resolves": all(
            m["technique_id"] in ATLAS_TECHNIQUES
            for m in ATLAS_MAPPING if m["technique_id"] is not None),
        "every_mitigation_resolves": all(
            mid in ATLAS_MITIGATIONS
            for ids in _TECHNIQUE_MITIGATION_IDS.values()
            for mid in ids),
        "mapped_rule_ids_covered": security.union(
            ANALYZER_EMITTED_EXTRA) == set(_MAPPING_BY_RULE),
    }
