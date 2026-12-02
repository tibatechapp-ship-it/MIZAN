"""Reproduction tests for the 2026-12-03 static-review findings.

Every test here encodes a defect named in the wide static review of
``3ad1cd4`` (deceptive-success paths and secret hygiene). They are
written to FAIL against the reviewed snapshot and PASS after the fix
wave — the red→green delta IS the evidence that each finding was real
and is closed.

Scope (review items → tests):
  #1  requirements.txt ranges/includes silently dropped      → ReqContract
  #2  Poetry ``^``/``~``/``!=`` text-cleaned into pins,
      prerelease suffix truncated                            → PoetryContract
  #3  file-collection truncation/unreadable paths invisible
      to the completion decision                             → CollectionContract
  #4  verify_all_tags token in remote URL / unmasked cmd
      repr / unhandled missing token                         → TagVerifierHygiene
  #8  analyze_repository executed twice per full scan        → SharedSnapshot
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mizan.cli import _collect_incomplete_sources, full_scan_repository
from mizan.detector import _read_pyproject_dependencies, collect_files
from mizan.scan import main as scan_main
from mizan.scan import scan_repository as vuln_scan_repository
from mizan.scanner import scan_repository as code_scan_repository
from mizan.vulnerabilities import parse_dependencies

# Deliberate FAKE fixture: assembled from parts and kept LOW-entropy
# (repeated character run) so secret scanners cannot flag it, while the
# runtime string still matches the ghp_ shape that the masking rules
# must catch (review 3ad1cd4 #4).
SENTINEL_TOKEN = "ghp_" + "A" * 36

_SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


@contextmanager
def _chdir(path):
    previous = os.getcwd()
    os.chdir(str(path))
    try:
        yield
    finally:
        os.chdir(previous)


def _load_tag_verifier():
    spec = importlib.util.spec_from_file_location(
        "verify_all_tags_under_test", _SCRIPTS / "verify_all_tags.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ReqContractTests(unittest.TestCase):
    """Review #1 — requirements.txt analysis must be honest."""

    def test_version_range_is_unresolved_never_checked(self):
        with tempfile.TemporaryDirectory() as temp:
            req = Path(temp) / "requirements.txt"
            req.write_text("flask>=2\nrequests==2.31.0\n", encoding="utf-8")
            deps = parse_dependencies([req])
        flask = [d for d in deps if d["name"] == "flask"]
        self.assertEqual(len(flask), 1, "a range must surface as ONE record")
        self.assertIsNone(flask[0]["version"])
        self.assertEqual(flask[0]["version_source"],
                         "manifest-range-unresolved")
        pinned = [d for d in deps if d["name"] == "requests"]
        self.assertEqual(pinned[0]["version"], "2.31.0")

    def test_local_include_pins_are_followed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "-r base.txt\nflask==1.0\n", encoding="utf-8")
            (root / "base.txt").write_text(
                "requests==2.31.0\n", encoding="utf-8")
            deps = parse_dependencies([root / "requirements.txt",
                                       root / "base.txt"])
        names = {(d["name"], d["version"]) for d in deps if d["version"]}
        self.assertIn(("flask", "1.0"), names)
        self.assertIn(("requests", "2.31.0"), names,
                      "pins inside a followed -r include are dependencies")

    def test_missing_include_is_diagnosed(self):
        with tempfile.TemporaryDirectory() as temp:
            req = Path(temp) / "requirements.txt"
            req.write_text("-r missing.txt\n", encoding="utf-8")
            deps = parse_dependencies([req])
        includes = [d for d in deps
                    if d.get("version_source") == "manifest-include-unresolved"]
        self.assertEqual(len(includes), 1)
        self.assertIsNone(includes[0]["version"])
        self.assertEqual(includes[0].get("reason"), "missing")

    def test_include_outside_scan_root_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "repo"
            root.mkdir()
            outside = base / "private-requirements.txt"
            outside.write_text("privatepkg==9.9.9\\n", encoding="utf-8")
            req = root / "requirements.txt"
            req.write_text(f"-r {outside}\\n", encoding="utf-8")
            deps = parse_dependencies([req], root=root)
        unresolved = [d for d in deps
                      if d.get("version_source") == "manifest-include-unresolved"]
        self.assertTrue(unresolved)
        self.assertEqual(unresolved[0].get("reason"), "outside-root")
        self.assertNotIn(("privatepkg", "9.9.9"),
                         {(d["name"], d["version"]) for d in deps if d["version"]})

    def test_symlink_include_outside_scan_root_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "repo"
            root.mkdir()
            outside = base / "private-requirements.txt"
            outside.write_text("privatepkg==9.9.9\\n", encoding="utf-8")
            link = root / "external.txt"
            try:
                link.symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation is unavailable")
            req = root / "requirements.txt"
            req.write_text("-r external.txt\\n", encoding="utf-8")
            deps = parse_dependencies([req], root=root)
        unresolved = [d for d in deps
                      if d.get("version_source") == "manifest-include-unresolved"]
        self.assertTrue(unresolved)
        self.assertEqual(unresolved[0].get("reason"), "outside-root")

    def test_invalid_utf8_requirements_are_incomplete_not_silently_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            req = Path(temp) / "requirements.txt"
            req.write_bytes(b"requests==2.31.0\\n\\xff")
            deps = parse_dependencies([req], root=req.parent)
        unresolved = [d for d in deps
                      if d.get("version_source") == "manifest-include-unresolved"]
        self.assertTrue(unresolved)
        self.assertEqual(unresolved[0].get("reason"), "invalid-encoding")

    def test_include_cycle_is_diagnosed_without_looping(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "-r base.txt\nflask==1.0\n", encoding="utf-8")
            (root / "base.txt").write_text(
                "-r requirements.txt\nrequests==2.31.0\n", encoding="utf-8")
            deps = parse_dependencies([root / "requirements.txt",
                                       root / "base.txt"])
        includes = [d for d in deps
                    if d.get("version_source") == "manifest-include-unresolved"]
        self.assertTrue(includes, "the cycle must be recorded")
        self.assertTrue(any(i.get("reason") == "cycle" for i in includes))
        names = {(d["name"], d["version"]) for d in deps if d["version"]}
        self.assertIn(("flask", "1.0"), names)

    def test_exclusion_constraint_is_never_a_pin(self):
        with tempfile.TemporaryDirectory() as temp:
            req = Path(temp) / "requirements.txt"
            req.write_text("flask!=2.0.0\n", encoding="utf-8")
            deps = parse_dependencies([req])
        flask = [d for d in deps if d["name"] == "flask"]
        self.assertEqual(len(flask), 1)
        self.assertIsNone(flask[0]["version"],
                          "!=2.0.0 names every version EXCEPT one — never "
                          "an installed version")

    def test_requirements_range_makes_vuln_scan_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            req = Path(temp) / "requirements.txt"
            req.write_text("flask>=2\n", encoding="utf-8")
            with patch("mizan.scan.check_vulnerabilities_batch",
                       return_value=[]):
                result = vuln_scan_repository(Path(temp))
        self.assertTrue(result["unresolved_dependencies"],
                        "a range-only repo is never fully checked")
        self.assertIn("deps-unresolved", result["incomplete_sources"])


class PoetryContractTests(unittest.TestCase):
    """Review #2 — Poetry constraints keep their semantics."""

    def _records(self, spec):
        with tempfile.TemporaryDirectory() as temp:
            pyproject = Path(temp) / "pyproject.toml"
            pyproject.write_text(
                '[tool.poetry.dependencies]\n'
                f'flask = "{spec}"\n'
                'python = "^3.11"\n',
                encoding="utf-8")
            with patch("mizan.detector._env_resolve_enabled",
                       return_value=False):
                records = list(_read_pyproject_dependencies(pyproject))
        return {(d["name"], d["version"], d["version_source"])
                for d in records if d["name"] == "flask"}

    def test_caret_constraint_is_not_a_pin(self):
        records = self._records("^2.0.0")
        self.assertEqual(records, {("flask", None,
                                    "manifest-range-unresolved")})

    def test_tilde_constraint_is_not_a_pin(self):
        records = self._records("~2.0.0")
        self.assertEqual(records, {("flask", None,
                                    "manifest-range-unresolved")})

    def test_exclusion_constraint_is_not_a_pin(self):
        records = self._records("!=2.0.0")
        self.assertEqual(records, {("flask", None,
                                    "manifest-range-unresolved")})

    def test_prerelease_suffix_is_preserved_on_exact_pin(self):
        records = self._records("2.0.0rc1")
        self.assertEqual(records, {("flask", "2.0.0rc1", "manifest-pin")})

    def test_exact_version_still_pin(self):
        records = self._records("2.0.0")
        self.assertEqual(records, {("flask", "2.0.0", "manifest-pin")})

    def test_wildcard_is_unresolved(self):
        records = self._records("*")
        self.assertEqual(records, {("flask", None,
                                    "manifest-range-unresolved")})


class CollectionContractTests(unittest.TestCase):
    """Review #3 — truncation and unreadable paths enter the decision."""

    def _walk_with_unreadable(self, sentinel_name):
        real_walk = os.walk

        def fake_walk(top, onerror=None, **kwargs):
            for current, dirs, names in real_walk(top, **kwargs):
                if Path(current).name == sentinel_name \
                        and Path(current) != Path(top):
                    if onerror is not None:
                        onerror(PermissionError(13, str(current)))
                    continue
                yield current, dirs, names

        return fake_walk

    def test_unreadable_directory_is_surfaced_by_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "flask==1.0\n", encoding="utf-8")
            hidden = root / "vault"
            hidden.mkdir()
            (hidden / "leaked.py").write_text("x=1\n", encoding="utf-8")
            with patch("mizan.scan.check_vulnerabilities_batch",
                       return_value=[]), \
                 patch("mizan.detector.os.walk",
                       self._walk_with_unreadable("vault")):
                result = vuln_scan_repository(root)
        self.assertTrue(result.get("unreadable_paths"),
                        "an unreadable directory is a coverage gap")
        self.assertIn("file-collection", result["incomplete_sources"])

    def test_truncated_scan_cannot_exit_clean(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "flask==1.0\n", encoding="utf-8")
            for index in range(4):
                (root / f"m{index}.txt").write_text("x\n", encoding="utf-8")
            with patch("mizan.scan.check_vulnerabilities_batch",
                       return_value=[]), \
                 patch("mizan.detector.MAX_FILES", 2):
                exit_code = scan_main([str(root), "--format", "json"])
        self.assertEqual(exit_code, 2,
                         "truncation must be incomplete (2), never clean (0)")

    def test_truncation_recorded_in_result(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "flask==1.0\n", encoding="utf-8")
            for index in range(4):
                (root / f"m{index}.txt").write_text("x\n", encoding="utf-8")
            with patch("mizan.scan.check_vulnerabilities_batch",
                       return_value=[]), \
                 patch("mizan.detector.MAX_FILES", 2):
                result = vuln_scan_repository(root)
        self.assertTrue(result["truncated"])
        self.assertIn("file-collection", result["incomplete_sources"])

    def test_deliberate_exclusions_are_not_errors(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "flask==1.0\n", encoding="utf-8")
            for ignored in (".git", "node_modules", ".venv"):
                (root / ignored).mkdir()
                (root / ignored / "inside.txt").write_text(
                    "x\n", encoding="utf-8")
            with patch("mizan.scan.check_vulnerabilities_batch",
                       return_value=[]):
                result = vuln_scan_repository(root)
        self.assertEqual(result.get("unreadable_paths") or [], [],
                         "IGNORED trees are deliberate exclusions, not "
                         "accidental coverage gaps")
        self.assertNotIn("file-collection", result["incomplete_sources"])

    def test_gate_collector_flags_truncated_detection(self):
        sources = _collect_incomplete_sources({
            "scanners_failed": [],
            "detection": {"scan_limit_reached": True,
                          "unreadable_paths": ["/repo/vault"]},
        })
        self.assertIn("file-collection", sources)

    def test_gate_collector_flags_top_level_unreadable(self):
        sources = _collect_incomplete_sources({
            "scanners_failed": [],
            "unreadable_paths": ["/repo/vault"],
        })
        self.assertIn("file-collection", sources)

    def test_clean_collection_adds_no_source(self):
        sources = _collect_incomplete_sources({
            "scanners_failed": [],
            "detection": {"scan_limit_reached": False,
                          "unreadable_paths": []},
        })
        self.assertNotIn("file-collection", sources)


class TagVerifierHygieneTests(unittest.TestCase):
    """Review #4 — the token never touches config, argv, or messages."""

    def _init_repo(self, work, origin):
        def git(*args, cwd):
            subprocess.run(["git", *args], cwd=cwd, check=True,
                           capture_output=True)

        subprocess.run(["git", "init", "--bare", str(origin)], check=True,
                       capture_output=True)
        subprocess.run(["git", "init", str(work)], check=True,
                       capture_output=True)
        (work / "f.txt").write_text("x\n", encoding="utf-8")
        git("add", ".", cwd=work)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-m", "m",
            cwd=work)
        git("tag", "v1.0.0", cwd=work)
        git("push", str(origin), "HEAD:refs/heads/main", cwd=work)
        git("push", str(origin), "v1.0.0", cwd=work)
        git("remote", "add", "origin", str(origin), cwd=work)

    def test_sh_failure_message_never_contains_the_command_token(self):
        module = _load_tag_verifier()
        with patch.object(module.subprocess, "run",
                          return_value=SimpleNamespace(
                              returncode=1, stdout="", stderr="boom")):
            with self.assertRaises(RuntimeError) as raised:
                module.sh(["git", "remote", "set-url", "origin",
                           f"https://x-access-token:{SENTINEL_TOKEN}"
                           "@github.com/o/r"])
        self.assertNotIn(SENTINEL_TOKEN, str(raised.exception),
                         "sh() masks stderr but leaks cmd repr — both must "
                         "be masked")

    def test_verifier_never_rewrites_the_remote_url(self):
        module = _load_tag_verifier()
        with tempfile.TemporaryDirectory() as temp:
            origin = Path(temp) / "origin.git"
            work = Path(temp) / "work"
            self._init_repo(work, origin)
            calls = []
            real_run = module.subprocess.run

            def recorder(cmd, **kwargs):
                calls.append(list(cmd))
                return real_run(cmd, **kwargs)

            env = dict(os.environ, MIZAN_GH_TOKEN=SENTINEL_TOKEN)
            with patch.object(module.subprocess, "run", recorder), \
                 patch.dict(os.environ, env, clear=False), \
                 _chdir(work), \
                 patch.object(sys, "argv", ["verify_all_tags.py"]):
                exit_code = module.main()
            self.assertEqual(exit_code, 0)
            self.assertTrue(calls)
            for cmd in calls:
                self.assertNotIn("set-url", cmd,
                                 "the remote URL must never be rewritten")
            config = (work / ".git" / "config").read_text(encoding="utf-8")
            self.assertNotIn(SENTINEL_TOKEN, config)

    def test_verifier_output_never_contains_the_token(self):
        module = _load_tag_verifier()
        with tempfile.TemporaryDirectory() as temp:
            origin = Path(temp) / "origin.git"
            work = Path(temp) / "work"
            self._init_repo(work, origin)
            env = dict(os.environ, MIZAN_GH_TOKEN=SENTINEL_TOKEN)
            proc = subprocess.run(
                [sys.executable, str(_SCRIPTS / "verify_all_tags.py")],
                cwd=work, env=env, capture_output=True, text=True,
                timeout=120)
        self.assertEqual(proc.returncode, 0)
        combined = proc.stdout + proc.stderr
        self.assertNotIn(SENTINEL_TOKEN, combined)

    def test_missing_token_is_a_clean_exit_two(self):
        module = _load_tag_verifier()
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp) / "work"
            subprocess.run(["git", "init", str(work)], check=True,
                           capture_output=True)
            stripped = {k: v for k, v in os.environ.items()
                        if k != "MIZAN_GH_TOKEN"}
            with patch.dict(os.environ, stripped, clear=True), \
                 _chdir(work), \
                 patch.object(sys, "argv", ["verify_all_tags.py"]):
                exit_code = module.main()
        self.assertEqual(exit_code, 2)


class SharedSnapshotTests(unittest.TestCase):
    """Review #8 — one repository analysis per full scan."""

    def test_analysis_runs_once_per_full_scan(self):
        calls = []
        from mizan import analyzer as analyzer_module
        real_analyze = analyzer_module.analyze_repository

        def spy(directory="."):
            calls.append(str(directory))
            return real_analyze(directory)

        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "app.py").write_text("x = 1\n", encoding="utf-8")
            with patch("mizan.cli.analyze_repository", spy), \
                 patch("mizan.scanner.analyze_repository", spy):
                result = full_scan_repository(temp, jobs=2)
        self.assertEqual(len(calls), 1,
                         "analyze_repository must run ONCE per full scan")
        # A plain temp dir is not a git repo — the git/change_risk passes
        # are expected to isolate-error there; what must NOT fail are the
        # shared-analysis consumer sections.
        self.assertNotIn("analysis", result.get("scanners_failed", []))
        self.assertNotIn("scanner", result.get("scanners_failed", []))

    def test_full_scan_scanner_section_matches_standalone(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "app.py").write_text(
                # Planted finding fixture: the name-based rule
                # hardcoded-secret-candidate fires on the assignment; the
                # VALUE is deliberately low-entropy fake text so secret
                # scanners (GitGuardian) never flag this test file as
                # holding a real vendor key.
                'API_TOKEN = "aab-aab-aab-aab"\n',
                encoding="utf-8")
            standalone = code_scan_repository(temp)
            full = full_scan_repository(temp, jobs=2)
        standalone_rules = sorted(f["rule"] for f in standalone["findings"])
        full_rules = sorted(f["rule"] for f in full["scanner"]["findings"])
        self.assertEqual(standalone_rules, full_rules,
                         "refactor must keep scanner findings equivalent")


if __name__ == "__main__":
    unittest.main()
