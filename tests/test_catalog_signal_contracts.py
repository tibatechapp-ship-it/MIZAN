"""Direct behavior tests for catalogued CI and dependency signals."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mizan.ci_scanner import inspect_ci_file
from mizan.dependency_scanner import collect_dependency_inventory


class CISignalContractTests(unittest.TestCase):
    def _inspect(self, body):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        workflow = root / ".github" / "workflows" / "ci.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text(body, encoding="utf-8")
        return inspect_ci_file(workflow, root)

    def test_file_read_error_emits_catalogued_signal(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        workflow = root / ".github" / "workflows" / "ci.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text("name: CI\n", encoding="utf-8")
        with patch.object(Path, "read_text", side_effect=PermissionError("denied")):
            findings = inspect_ci_file(workflow, root)
        self.assertIn("ci-file-read-error", [item["rule"] for item in findings])
        readable = self._inspect("name: CI\n")
        self.assertNotIn("ci-file-read-error", [item["rule"] for item in readable])

    def test_persisted_credentials_explicit_true_false_and_default(self):
        explicit_true = self._inspect(
            "name: CI\njobs:\n  test:\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n          persist-credentials: true\n"
        )
        explicit_false = self._inspect(
            "name: CI\njobs:\n  test:\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n          persist-credentials: false\n"
        )
        omitted_default = self._inspect(
            "name: CI\njobs:\n  test:\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
        )
        quoted_false = self._inspect(
            "name: CI\njobs:\n  test:\\n    steps:\\n"
            "      - uses: actions/checkout@v4\\n"
            "        with:\\n          persist-credentials: \"false\"\\n"
        )
        self.assertIn("persisted-git-credentials", [x["rule"] for x in explicit_true])
        self.assertNotIn("persisted-git-credentials", [x["rule"] for x in explicit_false])
        self.assertIn("persisted-git-credentials", [x["rule"] for x in omitted_default])
        self.assertNotIn("persisted-git-credentials", [x["rule"] for x in quoted_false])
        default_finding = next(
            x for x in omitted_default if x["rule"] == "persisted-git-credentials"
        )
        self.assertIn("default is true", default_finding["message"])

    def test_continue_on_error_positive_and_negative(self):
        positive = self._inspect(
            "name: CI\njobs:\n  test:\n    steps:\n"
            "      - run: pytest\n        continue-on-error: true\n"
        )
        negative = self._inspect(
            "name: CI\njobs:\n  test:\n    steps:\n"
            "      - run: pytest\n        continue-on-error: false\n"
        )
        self.assertIn("continue-on-error", [x["rule"] for x in positive])
        self.assertNotIn("continue-on-error", [x["rule"] for x in negative])


class DependencySignalContractTests(unittest.TestCase):
    def _inventory(self, files):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for name, body in files.items():
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
        return collect_dependency_inventory(root)

    @staticmethod
    def _uv_lock(*versions):
        chunks = ["version = 1\n"]
        for version in versions:
            chunks.append(
                "[[package]]\n"
                'name = "requests"\n'
                f'version = "{version}"\n'
                'source = { registry = "https://pypi.org/simple" }\n'
            )
        return "".join(chunks)

    @staticmethod
    def _pyproject(constraint="requests>=2.0"):
        return (
            "[project]\nname = \"fixture\"\n"
            f'dependencies = ["{constraint}"]\n'
        )

    def test_missing_lock_package_emits_signal(self):
        result = self._inventory({
            "pyproject.toml": self._pyproject(),
            "uv.lock": self._uv_lock(),
        })
        self.assertIn(
            "manifest-lockfile-missing",
            [item["rule"] for item in result["findings"]],
        )
        matched = self._inventory({
            "pyproject.toml": self._pyproject(),
            "uv.lock": self._uv_lock("2.32.0"),
        })
        self.assertNotIn(
            "manifest-lockfile-missing",
            [item["rule"] for item in matched["findings"]],
        )

    def test_multiple_lock_releases_emit_signal(self):
        result = self._inventory({
            "pyproject.toml": self._pyproject(),
            "uv.lock": self._uv_lock("2.31.0", "2.32.0"),
        })
        self.assertIn(
            "manifest-lockfile-ambiguous",
            [item["rule"] for item in result["findings"]],
        )
        unique = self._inventory({
            "pyproject.toml": self._pyproject(),
            "uv.lock": self._uv_lock("2.32.0"),
        })
        self.assertNotIn(
            "manifest-lockfile-ambiguous",
            [item["rule"] for item in unique["findings"]],
        )

    def test_constraint_conflict_emits_signal(self):
        result = self._inventory({
            "pyproject.toml": self._pyproject("requests>=99.0"),
            "uv.lock": self._uv_lock("2.32.0"),
        })
        self.assertIn(
            "manifest-lockfile-conflict",
            [item["rule"] for item in result["findings"]],
        )
        compatible = self._inventory({
            "pyproject.toml": self._pyproject("requests>=2.0"),
            "uv.lock": self._uv_lock("2.32.0"),
        })
        self.assertNotIn(
            "manifest-lockfile-conflict",
            [item["rule"] for item in compatible["findings"]],
        )

    def test_oversized_manifest_emits_signal(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / "requirements.txt").write_text(
            "#" + ("x" * (2 * 1024 * 1024)) + "\n", encoding="utf-8"
        )
        result = collect_dependency_inventory(root)
        self.assertIn(
            "manifest-too-large",
            [item["rule"] for item in result["findings"]],
        )
        (root / "requirements.txt").write_text(
            "requests==2.32.0\n", encoding="utf-8"
        )
        small = collect_dependency_inventory(root)
        self.assertNotIn(
            "manifest-too-large",
            [item["rule"] for item in small["findings"]],
        )

    def test_invalid_manifest_emits_signal(self):
        result = self._inventory({"package.json": "{invalid json"})
        self.assertIn(
            "invalid-dependency-manifest",
            [item["rule"] for item in result["findings"]],
        )
        valid = self._inventory({"package.json": '{"dependencies":{"left-pad":"1.3.0"}}'})
        self.assertNotIn(
            "invalid-dependency-manifest",
            [item["rule"] for item in valid["findings"]],
        )


if __name__ == "__main__":
    unittest.main()
