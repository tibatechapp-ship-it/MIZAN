"""Wave 7-J-3: the MITRE D3FEND defensive display layer over MIZAN findings.

Strategic-layer stage 3/9 (plan section ك, measured 2026-11-29): after
the 7-J-2 categorical ATT&CK mapping, this layer answers the defensive
question "how would this class of weakness be detected / isolated /
hardened?" by chaining each rule's mapped ATT&CK technique to the
countermeasures MITRE D3FEND publishes for it in its OWN official
inferred-mapping artifact — no hand-curated technique correspondence of
ours is introduced at this level.

Doctrine (same as 7-J-2, measured not guessed):

  * The countermeasures are extracted from the pinned upstream artifact
    (d3fend.mitre.org release 1.6.0, d3fend-full-mappings.json — the
    official SPARQL-inferred relationships, 16,249 bindings) and the
    ontology graph (d3fend.json, 7,688 objects) for the official
    D3-ids. Both files are checksummed in D3FEND_SNAPSHOT and
    re-verified live by scripts/measure_7j3_d3fend_snapshot.py.
  * Every record carries ``source``, ``license``, ``fetched_at``.
  * The measured parent-fallback is recorded explicitly: T1059.004
    (Unix Shell) has ZERO direct official mappings in release 1.6.0 —
    its parent T1059 carries them; the fallback is marked on every
    record served through it, never presented as a direct mapping.
  * Display only: defensive advice, never a claim of compliance,
    protection, or coverage; never feeds blocking decisions; no
    execution — the plan's red lines hold verbatim.
"""

from mizan.attack_ref import ATTACK_MAPPING

SCHEMA = "mizan.d3fend-reference.v1"

D3FEND_SNAPSHOT = {
    "publisher": "MITRE D3FEND (d3fend.mitre.org)",
    "release": "1.6.0",
    "ontology_url": ("https://d3fend.mitre.org/ontologies/d3fend/"
                     "1.6.0/d3fend.json"),
    "ontology_sha256": ("e1546d432c6aa64d45b62dd9e9484b0774ae84de7ff3605"
                        "ff9dd4e20278957bf"),
    "ontology_bytes": 4833645,
    "ontology_objects": 7688,
    "mappings_url": ("https://d3fend.mitre.org/ontologies/d3fend/"
                     "1.6.0/d3fend-full-mappings.json"),
    "mappings_sha256": ("098e48e2c6de532ac37be6ecdd532da6bb78e85906927"
                        "c2bcc78b53c45cfe04f"),
    "mappings_bytes": 60304720,
    "mappings_bindings": 16249,
    "fetched_at": "2026-11-29",
    "license": ("MITRE D3FEND Terms of Use — non-exclusive royalty-free "
                "for research/development/commercial with attribution "
                "(same style as ATT&CK, measured 2026-11-29); ontology "
                "repository code MIT; release page: Copyright © 2025 "
                "The MITRE Corporation, Approved for Public Release; "
                "Distribution Unlimited #20-2338 and #23-1207"),
    "attribution": "NOTICE.md (root), MITRE D3FEND section",
}

_SOURCE = ("MITRE D3FEND release 1.6.0 official inferred mappings "
           "(pinned snapshot, " + D3FEND_SNAPSHOT["fetched_at"] + ")")
_LICENSE = D3FEND_SNAPSHOT["license"]
_FETCHED_AT = D3FEND_SNAPSHOT["fetched_at"]


def _cm(d3fend_id, label, relationship):
    """Build one countermeasure record with its provenance attached."""
    return {
        "d3fend_id": d3fend_id,
        "label": label,
        "relationship": relationship,
        "source": _SOURCE,
        "license": _LICENSE,
        "fetched_at": _FETCHED_AT,
    }


# Countermeasures extracted verbatim from the official inferred-mapping
# artifact for each ATT&CK technique used by the 7-J-2 layer, deduped on
# (d3fend technique, relationship). T1059.004 is empty BY MEASUREMENT —
# release 1.6.0 maps its parent T1059 (the explicit fallback below).
OFFICIAL_COUNTERMEASURES = {
    "T1059": (
        _cm("D3-CF", "Content Filtering", "Isolate"),
        _cm("D3-CM", "Content Modification", "Isolate"),
        _cm("D3-CQ", "Content Quarantine", "Isolate"),
        _cm("D3-DF", "Decoy File", "Deceive"),
        _cm("D3-DA", "Dynamic Analysis", "Detect"),
        _cm("D3-EFA", "Emulated File Analysis", "Detect"),
        _cm("D3-EAL", "Executable Allowlisting", "Isolate"),
        _cm("D3-EDL", "Executable Denylisting", "Isolate"),
        _cm("D3-FA", "File Analysis", "Detect"),
        _cm("D3-FE", "File Encryption", "Harden"),
        _cm("D3-FEV", "File Eviction", "Evict"),
        _cm("D3-FIM", "File Integrity Monitoring", "Detect"),
        _cm("D3-LFP", "Local File Permissions", "Isolate"),
        _cm("D3-RFAM", "Remote File Access Mediation", "Isolate"),
        _cm("D3-RF", "Restore File", "Restore"),
    ),
    "T1059.004": (),
    "T1190": (
        _cm("D3-APCA", "Application Protocol Command Analysis", "Detect"),
        _cm("D3-CSPP", "Client-server Payload Profiling", "Detect"),
        _cm("D3-DQSA", "Database Query String Analysis", "Detect"),
        _cm("D3-ISVA", "Inbound Session Volume Analysis", "Detect"),
        _cm("D3-ITF", "Inbound Traffic Filtering", "Isolate"),
        _cm("D3-NTCD", "Network Traffic Community Deviation", "Detect"),
        _cm("D3-NTF", "Network Traffic Filtering", "Isolate"),
        _cm("D3-NTSA", "Network Traffic Signature Analysis", "Detect"),
        _cm("D3-PHDURA", "Per Host Download-Upload Ratio Analysis",
            "Detect"),
        _cm("D3-PSEP", "Process Segment Execution Prevention", "Harden"),
        _cm("D3-PMAD", "Protocol Metadata Anomaly Detection", "Detect"),
        _cm("D3-RTSD", "Remote Terminal Session Detection", "Detect"),
        _cm("D3-SAOR", "Segment Address Offset Randomization", "Harden"),
        _cm("D3-UGLPA", "User Geolocation Logon Pattern Analysis",
            "Detect"),
    ),
    "T1552.001": (
        _cm("D3-CF", "Content Filtering", "Isolate"),
        _cm("D3-CM", "Content Modification", "Isolate"),
        _cm("D3-CQ", "Content Quarantine", "Isolate"),
        _cm("D3-DF", "Decoy File", "Deceive"),
        _cm("D3-FA", "File Analysis", "Detect"),
        _cm("D3-FE", "File Encryption", "Harden"),
        _cm("D3-FEV", "File Eviction", "Evict"),
        _cm("D3-FIM", "File Integrity Monitoring", "Detect"),
        _cm("D3-LFP", "Local File Permissions", "Isolate"),
        _cm("D3-RFAM", "Remote File Access Mediation", "Isolate"),
        _cm("D3-RF", "Restore File", "Restore"),
    ),
    "T1110.002": (
        _cm("D3-ANCI", "Authentication Cache Invalidation", "Evict"),
        _cm("D3-CDP", "Change Default Password", "Harden"),
        _cm("D3-CCSA", "Credential Compromise Scope Analysis", "Detect"),
        _cm("D3-CH", "Credential Hardening", "Harden"),
        _cm("D3-CR", "Credential Revocation", "Evict"),
        _cm("D3-CRO", "Credential Rotation", "Harden"),
        _cm("D3-CTS", "Credential Transmission Scoping", "Isolate"),
        _cm("D3-DUC", "Decoy User Credential", "Deceive"),
        _cm("D3-MFA", "Multi-factor Authentication", "Harden"),
        _cm("D3-OTP", "One-time Password", "Harden"),
        _cm("D3-PWA", "Password Authentication", "Harden"),
        _cm("D3-PR", "Password Rotation", "Harden"),
        _cm("D3-RIC", "Reissue Credential", "Restore"),
        _cm("D3-SPP", "Strong Password Policy", "Harden"),
    ),
    "T1557": (
        _cm("D3-APCA", "Application Protocol Command Analysis", "Detect"),
        _cm("D3-CSPP", "Client-server Payload Profiling", "Detect"),
        _cm("D3-NTCD", "Network Traffic Community Deviation", "Detect"),
        _cm("D3-NTF", "Network Traffic Filtering", "Isolate"),
        _cm("D3-NTSA", "Network Traffic Signature Analysis", "Detect"),
        _cm("D3-PHDURA", "Per Host Download-Upload Ratio Analysis",
            "Detect"),
        _cm("D3-PMAD", "Protocol Metadata Anomaly Detection", "Detect"),
        _cm("D3-RTSD", "Remote Terminal Session Detection", "Detect"),
        _cm("D3-UGLPA", "User Geolocation Logon Pattern Analysis",
            "Detect"),
    ),
    "T1040": (
        _cm("D3-DNSTA", "DNS Traffic Analysis", "Detect"),
    ),
    "T1195.002": (
        _cm("D3-AVE", "Asset Vulnerability Enumeration", "Model"),
        _cm("D3-RS", "Restore Software", "Restore"),
        _cm("D3-SWI", "Software Inventory", "Model"),
        _cm("D3-SU", "Software Update", "Harden"),
    ),
}

# Measured parent fallback (release 1.6.0): a sub-technique with no
# direct official mappings resolves through its parent — the record
# marks the fallback so it is never presented as a direct mapping.
PARENT_FALLBACK = {"T1059.004": "T1059"}


def countermeasures_for_technique(technique_id):
    """Return the official countermeasure records for one technique.

    A technique with direct official mappings serves them verbatim; a
    technique recorded in PARENT_FALLBACK serves the parent's records
    with ``via_parent`` set (never presented as direct); an unknown
    technique returns None — nothing is invented here.
    """
    tid = str(technique_id).strip()
    direct = OFFICIAL_COUNTERMEASURES.get(tid)
    if direct is None:
        return None
    if direct:
        return {"via_parent": None,
                "countermeasures": [dict(rec) for rec in direct]}
    parent = PARENT_FALLBACK.get(tid)
    if parent:
        return {"via_parent": parent,
                "countermeasures": [dict(rec)
                                    for rec in
                                    OFFICIAL_COUNTERMEASURES[parent]]}
    return {"via_parent": None, "countermeasures": []}


def countermeasures_for_rule(rule_id):
    """Chain the 7-J-2 rule mapping into the official D3FEND layer.

    Returns a display record: the rule's mapped technique and its
    official countermeasures — or an explicit unmapped record with the
    reason for rules the 7-J-2 layer recorded without a technique or
    ids it does not know. Never mutates its inputs, never guesses.
    """
    attack = None
    for record in ATTACK_MAPPING:
        if record["rule_id"] == str(rule_id).strip():
            attack = record
            break
    if attack is None:
        return {
            "schema": SCHEMA,
            "rule_id": str(rule_id).strip(),
            "mapped": False,
            "reason": "no categorical mapping recorded for this rule id",
            "countermeasures": [],
            "source": _SOURCE,
            "license": _LICENSE,
            "fetched_at": _FETCHED_AT,
        }
    if attack["technique_id"] is None:
        return {
            "schema": SCHEMA,
            "rule_id": attack["rule_id"],
            "mapped": False,
            "reason": attack["rationale"],
            "countermeasures": [],
            "source": _SOURCE,
            "license": _LICENSE,
            "fetched_at": _FETCHED_AT,
        }
    layer = countermeasures_for_technique(attack["technique_id"])
    return {
        "schema": SCHEMA,
        "rule_id": attack["rule_id"],
        "mapped": True,
        "technique_id": attack["technique_id"],
        "technique_name": attack["technique_name"],
        "via_parent": layer["via_parent"],
        "countermeasures": layer["countermeasures"],
        "source": _SOURCE,
        "license": _LICENSE,
        "fetched_at": _FETCHED_AT,
    }


def d3fend_surface():
    """Summarize the defensive layer for reports and tests."""
    direct = sum(1 for items in OFFICIAL_COUNTERMEASURES.values()
                 if items)
    total = sum(len(items) for items in OFFICIAL_COUNTERMEASURES.values())
    return {
        "schema": SCHEMA,
        "snapshot": dict(D3FEND_SNAPSHOT),
        "techniques_covered": len(OFFICIAL_COUNTERMEASURES),
        "techniques_with_direct_mappings": direct,
        "parent_fallbacks": dict(PARENT_FALLBACK),
        "countermeasure_records": total,
        "every_record_has_provenance": all(
            rec["source"] and rec["license"] and rec["fetched_at"]
            for items in OFFICIAL_COUNTERMEASURES.values()
            for rec in items),
        "every_record_has_official_id": all(
            rec["d3fend_id"] and rec["d3fend_id"].startswith("D3-")
            for items in OFFICIAL_COUNTERMEASURES.values()
            for rec in items),
    }
