"""CHANGELOG completeness guard — docs+guards wave (2026-11-28).

Measured failure mode being closed: the da3a578 placeholder push
(2026-11-26) silently replaced CHANGELOG.md with only the v0.17.0-dev
entries (~35 lines) — roughly 998 lines of release history dropped
through a truncated Contents-API parameter. The file stayed valid
markdown and the docs-consistency gate only checks specific strings, so
nothing in the suite would have caught it; the loss was discovered by
hand and restored byte-identically in 2b343a6. This guard turns silent
history truncation into a loud, named CI failure.

Floors are measured at guard time (1033 lines, 21 release headings) and
set deliberately below the current values: honest growth (a new release,
a new wave entry) only raises them, so the guard never blocks real work
— it fires only when history disappears. A deliberate restructure of the
changelog must update these floors consciously with the story recorded,
the same pattern as the baseline notes.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = ROOT / "CHANGELOG.md"

MIN_LINES = 900            # measured floor: 1033 lines at guard time
MIN_RELEASE_HEADINGS = 20  # measured floor: 21 release headings

RELEASE_HEADING = re.compile(r"^## \[", re.MULTILINE)


class ChangelogCompletenessTests(unittest.TestCase):
    def test_changelog_is_not_a_truncated_placeholder(self):
        lines = CHANGELOG.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(
            len(lines), MIN_LINES,
            "CHANGELOG.md shrank below the measured floor of "
            f"{MIN_LINES} lines — this is the da3a578 failure mode: a "
            "placeholder push silently replaced the full changelog with "
            "~35 lines and ~998 lines of release history vanished. "
            "Restore the full file; never publish a truncated history.")

    def test_release_history_is_intact(self):
        text = CHANGELOG.read_text(encoding="utf-8")
        headings = RELEASE_HEADING.findall(text)
        self.assertGreaterEqual(
            len(headings), MIN_RELEASE_HEADINGS,
            "release headings dropped below the measured floor of "
            f"{MIN_RELEASE_HEADINGS} — history truncation, the da3a578 "
            "failure mode")
        for anchor in ("## [0.1.0]", "## [0.16.0]", "## [0.17.0-dev]"):
            self.assertIn(
                anchor, text,
                f"release anchor `{anchor}` vanished from CHANGELOG.md — "
                "a head-truncation like da3a578 drops exactly these; "
                "restore the full history file")

    def test_live_audit_trust_waves_are_recorded(self):
        text = CHANGELOG.read_text(encoding="utf-8")
        for marker in (
                "الموجة 3 المقاسة", "الموجة 4 المقاسة",
                "الموجة 5 المقاسة", "F-01", "F-02", "F-07", "F-03"):
            self.assertIn(
                marker, text,
                f"trust-wave marker `{marker}` vanished from CHANGELOG.md "
                "— the live-audit narrative (F-01..F-07, 2026-11-26) is "
                "part of the release history and must not be silently "
                "dropped")


if __name__ == "__main__":
    unittest.main()
