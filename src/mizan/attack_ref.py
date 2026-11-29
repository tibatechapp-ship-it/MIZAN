"""Wave 7-J-2: the ATT&CK categorical reference layer over MIZAN findings.

Decision-maker directive "اعمل بحث وخطة للتطوير" produced the measured
research plan (docs/security/RESEARCH_COMPETITIVE_PLAN_2026-11-29.md,
section ك); wave 7-K closed first (2026-11-29) and wave 7-J-2 is the
strategic-layer stage-4 categorical reference: every MIZAN security rule
is mapped to the MITRE ATT&CK Enterprise technique whose behavior
corresponds to exploiting the vulnerable pattern the rule detects.

Doctrine encoded here (measured 2026-11-29, never guessed):

  * Every mapping carries its provenance verbatim — ``source``,
    ``license``, ``fetched_at`` — so no display layer can strip it.
  * The technique metadata is pinned to ONE upstream snapshot
    (mitre-attack/attack-stix-data tag v20.1, SHA-256 recorded below)
    and re-verified live by scripts/measure_7j2_attack_snapshot.py —
    the pinned-snapshot-with-evidence acceptance criterion.
  * Rules whose pattern has NO defensible categorical technique
    (robustness/race/quality classes) are recorded as ``technique=None``
    with the reason — a missing mapping is published, never invented.
  * Display only: no new detection rules are added (the FP-gate rule
    set is unchanged), no compliance or protection is claimed, and the
    mapping never feeds blocking decisions — reference data behind the
    plan's red lines.
"""

from mizan.plugins import PLUGINS

SCHEMA = "mizan.attack-reference.v1"

# The pinned upstream snapshot (measured live 2026-11-29): one tag, one
# file, one checksum — any drift is a named finding, never a silent refetch.
ATTACK_SNAPSHOT = {
    "repo": "mitre-attack/attack-stix-data",
    "tag": "v20.1",
    "path": "enterprise-attack/enterprise-attack-20.1.json",
    "source_url": ("https://raw.githubusercontent.com/mitre-attack/"
                   "attack-stix-data/v20.1/enterprise-attack/"
                   "enterprise-attack-20.1.json"),
    "upstream_sha256": ("539a843a7b53ed9749740b2123dddae3726b1a4831841"
                        "c32aca740b011b910b5"),
    "upstream_bytes": 55277605,
    "upstream_objects": 26699,
    "fetched_at": "2026-11-29",
    "license": ("MITRE ATT&CK Terms of Use — non-exclusive, royalty-free "
                "license for research, development, and commercial "
                "purposes with attribution (copyright designation and "
                "license reproduced in NOTICE.md)"),
    "attribution": "NOTICE.md (root), MITRE ATT&CK section",
}

_SOURCE = ("MITRE ATT&CK Enterprise, "
           + ATTACK_SNAPSHOT["tag"] + " (pinned snapshot, "
           + ATTACK_SNAPSHOT["fetched_at"] + ")")
_LICENSE = ATTACK_SNAPSHOT["license"]
_FETCHED_AT = ATTACK_SNAPSHOT["fetched_at"]

# Technique metadata extracted verbatim from the pinned snapshot; the
# drift script re-measures all four fields live against the same tag.
ATTACK_TECHNIQUES = {
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactics": ["execution"],
        "url": "https://attack.mitre.org/techniques/T1059",
    },
    "T1059.004": {
        "name": "Unix Shell",
        "tactics": ["execution"],
        "url": "https://attack.mitre.org/techniques/T1059/004",
    },
    "T1190": {
        "name": "Exploit Public-Facing Application",
        "tactics": ["initial-access"],
        "url": "https://attack.mitre.org/techniques/T1190",
    },
    "T1552.001": {
        "name": "Credentials In Files",
        "tactics": ["credential-access"],
        "url": "https://attack.mitre.org/techniques/T1552/001",
    },
    "T1110.002": {
        "name": "Password Cracking",
        "tactics": ["credential-access"],
        "url": "https://attack.mitre.org/techniques/T1110/002",
    },
    "T1557": {
        "name": "Adversary-in-the-Middle",
        "tactics": ["credential-access", "collection"],
        "url": "https://attack.mitre.org/techniques/T1557",
    },
    "T1040": {
        "name": "Network Sniffing",
        "tactics": ["credential-access", "discovery"],
        "url": "https://attack.mitre.org/techniques/T1040",
    },
    "T1195.002": {
        "name": "Compromise Software Supply Chain",
        "tactics": ["initial-access"],
        "url": "https://attack.mitre.org/techniques/T1195/002",
    },
}

_T = _SOURCE, _LICENSE, _FETCHED_AT


def _mapping(rule_id, technique_id, rationale, caveat=None):
    """Build one provenance-complete mapping record."""
    record = {
        "rule_id": rule_id,
        "technique_id": technique_id,
        "relationship": "vulnerable-pattern-for",
        "rationale": rationale,
        "caveat": caveat,
        "source": _T[0],
        "license": _T[1],
        "fetched_at": _T[2],
    }
    if technique_id is None:
        record["relationship"] = "no-categorical-technique-recorded"
        record["technique_name"] = None
        record["technique_tactics"] = None
        record["technique_url"] = None
    else:
        tech = ATTACK_TECHNIQUES[technique_id]
        record["technique_name"] = tech["name"]
        record["technique_tactics"] = list(tech["tactics"])
        record["technique_url"] = tech["url"]
    return record


# The curated categorical layer (34 rules: the 32 security-plugin rules
# + the two analyzer-emitted rules of waves 7-G and 7.5). technique_id
# None = no defensible categorical technique — recorded, not invented.
ATTACK_MAPPING = (
    _mapping("dynamic-execution", "T1059",
             "crafted input reaching eval/exec executes "
             "attacker-chosen code in the interpreter"),
    _mapping("process-execution", "T1059",
             "the pattern launches external processes an attacker "
             "can steer toward interpreter commands"),
    _mapping("shell-true", "T1059.004",
             "shell=True hands the command string to a Unix shell — "
             "the classic Unix Shell technique"),
    _mapping("hardcoded-secret-candidate", "T1552.001",
             "credentials embedded in source files are exactly the "
             "unsecured-credential-in-files class"),
    _mapping("unsafe-deserialization", "T1190",
             "gadget-chain deserialization exploits the vulnerable "
             "routine to execute code",
             caveat="categorical, exposure-agnostic — the technique "
                    "assumes a public-facing deployment"),
    _mapping("yaml-unsafe-load", "T1190",
             "yaml.load without SafeLoader exploits the routine to "
             "execute code",
             caveat="categorical, exposure-agnostic"),
    _mapping("sql-injection", "T1190",
             "string-built SQL is the weakness exploited for "
             "public-facing initial access"),
    _mapping("request-to-sql", "T1190",
             "confirmed taint flow request→SQL is the exploitable "
             "weakness for public-facing initial access"),
    _mapping("path-traversal", "T1190",
             "traversal-collapsing path construction is the exploitable "
             "weakness for arbitrary file access"),
    _mapping("tarfile-extractall", "T1190",
             "archive extraction without member validation (Zip Slip) "
             "writes attacker-chosen files"),
    _mapping("jinja2-autoescape-false", "T1190",
             "autoescape off renders attacker-controlled templates — "
             "XSS/SSTI weakness exploited public-facing"),
    _mapping("django-mark-safe", "T1190",
             "mark_safe on tainted input bypasses escaping — XSS "
             "weakness exploited public-facing"),
    _mapping("xml-external-entity-parser", "T1190",
             "external entity resolution (XXE) is the exploitable "
             "weakness — file read / SSRF class"),
    _mapping("xml-parser-dangerous-settings", "T1190",
             "resolve_entities/no_network misconfiguration re-enables "
             "the XXE weakness"),
    _mapping("untrusted-proxy-header-trust", "T1190",
             "spoofable proxy headers bypass access-control decisions "
             "behind the proxy"),
    _mapping("unauthorized-object-access-candidate", "T1190",
             "missing object-level authorization (BOLA/IDOR) is the "
             "weakness exploited against public-facing APIs"),
    _mapping("flask-debug-enabled", "T1190",
             "the debug-mode interactive debugger executes code for "
             "anyone who reaches it"),
    _mapping("torch-unsafe-load", "T1190",
             "weights=True-by-default pickle loading exploits the "
             "loading routine to execute code",
             caveat="categorical, exposure-agnostic"),
    _mapping("hf-trust-remote-code", "T1190",
             "remote-code-trust model repos execute third-party code "
             "at load time — exploitation of the loading routine"),
    _mapping("hf-unpinned-download", "T1195.002",
             "unpinned upstream model references enable supply-chain "
             "substitution of the artifact"),
    _mapping("hardcoded-bind-all-interfaces", "T1190",
             "binding to all interfaces enlarges the externally "
             "reachable surface the technique targets",
             caveat="exposure-enabling pattern, not a vulnerability "
                    "by itself"),
    _mapping("weak-crypto", "T1110.002",
             "weak hash/cipher choices enable offline credential "
             "cracking"),
    _mapping("weak-crypto-key-size", "T1110.002",
             "undersized keys enable offline credential cracking"),
    _mapping("ssl-unverified-context", "T1557",
             "disabled certificate verification positions the adversary "
             "for the Adversary-in-the-Middle technique"),
    _mapping("tls-verification-disabled", "T1557",
             "verify=False TLS sessions position the adversary for "
             "the Adversary-in-the-Middle technique"),
    _mapping("ssl-insecure-version", "T1557",
             "obsolete TLS versions position the adversary for the "
             "Adversary-in-the-Middle technique"),
    _mapping("telnetlib-import", "T1040",
             "cleartext telnet credentials are exposed to network "
             "capture"),
    _mapping("ftplib-import", "T1040",
             "cleartext FTP credentials are exposed to network capture"),
    _mapping("paramiko-exec-command", "T1059",
             "remote command channels over SSH execute "
             "attacker-chosen commands"),
    _mapping("input-to-subprocess", "T1059",
             "confirmed taint flow input→subprocess executes "
             "attacker-chosen commands"),
    _mapping("ai-dangerous-deserialization", "T1190",
             "LangChain dangerous deserialization flag executes "
             "attacker-controlled objects",
             caveat="categorical, exposure-agnostic"),
    _mapping("request-without-timeout", None,
             "robustness/availability class — no categorical adversarial "
             "technique correspondence"),
    _mapping("hardcoded-tmp-path", None,
             "local race-condition class — exposure-agnostic, no "
             "categorical adversarial technique correspondence"),
    _mapping("bidi-override-chars", None,
             "code-review integrity class — conceals intent from "
             "reviewers, no runtime adversarial technique"),
)

_MAPPING_BY_RULE = {m["rule_id"]: m for m in ATTACK_MAPPING}


def _security_rule_ids():
    """Collect the registered security-plugin rule ids."""
    ids = set()
    for plugin in PLUGINS:
        if plugin.category == "security":
            ids.update(plugin.rules)
    return ids


# The two analyzer-emitted rules of waves 7-G and 7.5 (measured
# 2026-11-29: emitted by the analyzer, not yet in the plugin registry —
# a pre-existing registry gap recorded in the measurement note).
ANALYZER_EMITTED_EXTRA = ("ai-dangerous-deserialization",
                          "unauthorized-object-access-candidate")


def attack_reference_for_rule(rule_id):
    """Return the provenance-complete mapping record for one rule id.

    Returns None for rule ids outside the mapped surface (quality
    rules, plugin ids) — the caller decides how to display that,
    and nothing here invents a technique for an unmapped rule.
    """
    return _MAPPING_BY_RULE.get(str(rule_id).strip())


def attach_attack_reference(findings):
    """Attach the categorical ATT&CK reference to each finding.

    Read-only enrichment: every finding gets an additive
    ``attack_ref`` field — mapped rules carry the full provenance
    record; rules recorded without a technique carry the explicit
    ``mapped: False`` record with the reason; unmapped rule ids carry
    ``mapped: False`` with ``no mapping recorded`` — never a guessed
    technique. The original finding dicts are not mutated.
    """
    enriched = []
    for finding in findings:
        record = _MAPPING_BY_RULE.get(str(finding.get("rule_id", "")))
        if record is not None:
            if record["technique_id"] is None:
                attack_ref = {
                    "schema": SCHEMA,
                    "mapped": False,
                    "reason": record["rationale"],
                    "source": record["source"],
                    "license": record["license"],
                    "fetched_at": record["fetched_at"],
                }
            else:
                attack_ref = {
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
            attack_ref = {
                "schema": SCHEMA,
                "mapped": False,
                "reason": "no categorical mapping recorded for this "
                          "rule id",
                "source": _T[0],
                "license": _T[1],
                "fetched_at": _T[2],
            }
        enriched.append(dict(finding, attack_ref=attack_ref))
    return enriched


def mapping_surface():
    """Summarize the mapping surface for reports and tests."""
    security = _security_rule_ids()
    surface = {
        "schema": SCHEMA,
        "snapshot": dict(ATTACK_SNAPSHOT),
        "technique_count": len(ATTACK_TECHNIQUES),
        "mapping_count": len(ATTACK_MAPPING),
        "mapped": sum(1 for m in ATTACK_MAPPING
                      if m["technique_id"] is not None),
        "recorded_without_technique": sum(
            1 for m in ATTACK_MAPPING if m["technique_id"] is None),
        "registry_gap": [r for r in ANALYZER_EMITTED_EXTRA
                         if r not in security],
        "every_mapping_has_provenance": all(
            m["source"] and m["license"] and m["fetched_at"]
            for m in ATTACK_MAPPING),
        "every_technique_resolves": all(
            m["technique_id"] in ATTACK_TECHNIQUES
            for m in ATTACK_MAPPING if m["technique_id"] is not None),
        "mapped_rule_ids_covered": security.union(
            ANALYZER_EMITTED_EXTRA) == set(_MAPPING_BY_RULE),
    }
    return surface
