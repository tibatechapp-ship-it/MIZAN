"""Narrow Android manifest checks with explicit, auditable scope.

Only explicit exported=true declarations are considered. Components whose
export status is implicit are intentionally not guessed because the default
depends on targetSdkVersion and platform rules.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MAX_MANIFEST_CHARS = 2 * 1024 * 1024
COMPONENTS = frozenset({"activity", "activity-alias", "service", "receiver", "provider"})


def collect_findings(content: str) -> list[dict]:
    """Return candidate findings for explicitly exported, unpermissioned components.

    This is a review candidate, not proof of exploitability: public components
    may be intentional. Application-level permission is inherited by components.
    """
    if len(content) > MAX_MANIFEST_CHARS:
        return []
    try:
        root = ET.fromstring(content)
    except (ET.ParseError, ValueError):
        return []

    application = root.find("application")
    if application is None:
        return []

    app_permission = application.get(ANDROID_NS + "permission")
    findings = []
    for component in application:
        if component.tag not in COMPONENTS:
            continue
        if component.get(ANDROID_NS + "exported", "").lower() != "true":
            continue
        permission = component.get(ANDROID_NS + "permission") or app_permission
        if permission:
            continue
        name = component.get(ANDROID_NS + "name") or component.tag
        findings.append({
            "line": 0,
            "rule": "android-exported-component",
            "severity": "medium",
            "message": (
                f"Android {component.tag} {name!r} is explicitly exported "
                "without a manifest permission; verify that external apps "
                "are intended to invoke it."
            ),
        })
    return findings
