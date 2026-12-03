import tempfile
import unittest
from pathlib import Path

from mizan.container_scanner import scan_container_repository


class ContainerScannerTests(unittest.TestCase):
    def _scan(self, files):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return scan_container_repository(root)

    def test_dockerfile_flags_explicit_risky_build_instructions(self):
        result = self._scan({
            "Dockerfile": (
                "FROM ubuntu:latest\n"
                "USER root\n"
                "ADD https://example.invalid/tool.sh /tmp/tool.sh\n"
                "RUN curl -fsSL https://example.invalid/install.sh | sh\n"
            )
        })
        rules = {item["rule"] for item in result["findings"]}
        self.assertTrue({
            "container-floating-image-tag",
            "container-root-user",
            "container-remote-add",
            "container-shell-pipe",
        }.issubset(rules))

    def test_dockerfile_does_not_flag_stage_alias_digest_or_scratch(self):
        result = self._scan({
            "Dockerfile": (
                "FROM python:3.12-slim AS builder\n"
                "RUN python -m compileall .\n"
                "FROM builder AS final\n"
                "FROM scratch\n"
                "FROM registry.example:5000/app:1.2\n"
                "FROM example/app@sha256:abcdef\n"
            )
        })
        self.assertNotIn(
            "container-floating-image-tag",
            {item["rule"] for item in result["findings"]},
        )

    def test_compose_flags_privilege_host_network_socket_and_capabilities(self):
        result = self._scan({
            "compose.yaml": (
                "services:\n"
                "  app:\n"
                "    privileged: true\n"
                "    network_mode: host\n"
                "    user: root\n"
                "    cap_add:\n"
                "      - SYS_ADMIN\n"
                "    security_opt:\n"
                "      - seccomp:unconfined\n"
                "    volumes:\n"
                "      - /var/run/docker.sock:/var/run/docker.sock\n"
            )
        })
        rules = {item["rule"] for item in result["findings"]}
        self.assertTrue({
            "container-privileged-mode",
            "container-host-network",
            "container-root-user",
            "container-dangerous-capability",
            "container-unconfined-security-profile",
            "container-docker-socket-mounted",
        }.issubset(rules))

    def test_compose_safe_service_has_no_findings(self):
        result = self._scan({
            "compose.yaml": (
                "services:\n"
                "  app:\n"
                "    image: example/app:1.2\n"
                "    user: '10001:10001'\n"
                "    read_only: true\n"
                "    cap_drop:\n"
                "      - ALL\n"
            )
        })
        self.assertEqual(result["findings"], [])
        self.assertNotIn("error", result)

    def test_invalid_compose_is_visible_and_marks_scan_incomplete(self):
        result = self._scan({"compose.yaml": "services: [not-valid"})
        self.assertIn("container-config-parse-error",
                      {item["rule"] for item in result["findings"]})
        self.assertIn("error", result)

    def test_invalid_compose_shape_marks_scan_incomplete(self):
        result = self._scan({"compose.yaml": "services: []\n"})
        self.assertIn("container-config-invalid-shape",
                      {item["rule"] for item in result["findings"]})
        self.assertIn("error", result)

    def test_oversized_dockerfile_marks_scan_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Dockerfile").write_text(
                " " * (2 * 1024 * 1024 + 1), encoding="utf-8")
            result = scan_container_repository(root)
        self.assertIn("container-file-too-large",
                      {item["rule"] for item in result["findings"]})
        self.assertIn("error", result)

    def test_scanner_is_read_only_and_reports_its_scope(self):
        result = self._scan({"Dockerfile": "FROM alpine:3.20\n"})
        self.assertEqual(result["files_scanned"], 1)
        self.assertEqual(result["mode"], "read-only")
        self.assertFalse(result["execution_performed"])


if __name__ == "__main__":
    unittest.main()
