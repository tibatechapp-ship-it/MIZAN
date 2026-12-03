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
        return [{
            "line": 0,
            "rule": "android-manifest-too-large",
            "severity": "warning",
            "message": (
                "Android manifest exceeds the parser size limit; component "
                "exposure was not evaluated."
            ),
        }]
    try:
        root = ET.fromstring(content)
    except (ET.ParseError, ValueError):
        return [{
            "line": 0,
            "rule": "android-manifest-parse-error",
            "severity": "warning",
            "message": (
                "Android manifest is malformed; component exposure was not "
                "evaluated."
            ),
        }]

    if root.tag.rsplit("}", 1)[-1] != "manifest":
        return [{
            "line": 0,
            "rule": "android-manifest-unrecognized-root",
            "severity": "warning",
            "message": (
                "AndroidManifest.xml does not have a manifest root element; "
                "security checks were not evaluated."
            ),
        }]

    application = next(
        (child for child in root
         if child.tag.rsplit("}", 1)[-1] == "application"),
        None,
    )
    if application is None:
        return []

    app_permission = application.get(ANDROID_NS + "permission")
    findings = []

    app_flags = (
        (
            "debuggable",
            "android-debuggable-enabled",
            "Application is explicitly debuggable; disable android:debuggable in release builds.",
        ),
        (
            "usesCleartextTraffic",
            "android-cleartext-traffic-enabled",
            "Application explicitly permits cleartext network traffic; require TLS unless a reviewed exception exists.",
        ),
        (
            "allowBackup",
            "android-backup-enabled",
            "Application explicitly allows backup; review backup rules and exclude sensitive application data.",
        ),
    )
    for attribute, rule, message in app_flags:
        if application.get(ANDROID_NS + attribute, "").lower() == "true":
            findings.append({
                "line": 0,
                "rule": rule,
                "severity": "medium",
                "message": message,
            })
    for component in application:
        component_type = component.tag.rsplit("}", 1)[-1]
        if component_type not in COMPONENTS:
            continue
        if component.get(ANDROID_NS + "exported", "").lower() != "true":
            continue
        permission = component.get(ANDROID_NS + "permission") or app_permission
        if permission:
            continue
        name = component.get(ANDROID_NS + "name") or component_type
        findings.append({
            "line": 0,
            "rule": "android-exported-component",
            "severity": "medium",
            "message": (
                f"Android {component_type} {name!r} is explicitly exported "
                "without a manifest permission; verify that external apps "
                "are intended to invoke it."
            ),
        })
    return findings
