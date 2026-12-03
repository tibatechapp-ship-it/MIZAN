import tempfile
import unittest
from pathlib import Path

from mizan.container_scanner import scan_container_repository


class KubernetesScannerTests(unittest.TestCase):
    def _scan(self, files):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return scan_container_repository(root)

    def test_pod_flags_privileged_root_escalation_and_host_exposure(self):
        result = self._scan({
            "k8s/pod.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata:\n"
                "  name: risky\n"
                "spec:\n"
                "  hostNetwork: true\n"
                "  hostPID: true\n"
                "  automountServiceAccountToken: true\n"
                "  volumes:\n"
                "    - name: host\n"
                "      hostPath:\n"
                "        path: /var/run/docker.sock\n"
                "  containers:\n"
                "    - name: app\n"
                "      image: example/app:1.0\n"
                "      securityContext:\n"
                "        privileged: true\n"
                "        runAsUser: 0\n"
                "        allowPrivilegeEscalation: true\n"
                "        capabilities:\n"
                "          add: [SYS_ADMIN]\n"
            )
        })
        rules = {item["rule"] for item in result["findings"]}
        self.assertTrue({
            "k8s-host-network",
            "k8s-host-namespace",
            "k8s-service-account-token-auto-mounted",
            "k8s-hostpath-volume",
            "k8s-privileged-container",
            "k8s-root-container",
            "k8s-allow-privilege-escalation",
            "k8s-dangerous-capability",
        }.issubset(rules))

    def test_deployment_scans_pod_template_security_context(self):
        result = self._scan({
            "kubernetes/deployment.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata: {name: app}\n"
                "spec:\n"
                "  template:\n"
                "    spec:\n"
                "      containers:\n"
                "        - name: app\n"
                "          image: example/app:1.0\n"
                "          securityContext:\n"
                "            allowPrivilegeEscalation: true\n"
            )
        })
        self.assertIn(
            "k8s-allow-privilege-escalation",
            {item["rule"] for item in result["findings"]},
        )

    def test_safe_pod_has_no_findings(self):
        result = self._scan({
            "manifests/pod.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata: {name: safe}\n"
                "spec:\n"
                "  automountServiceAccountToken: false\n"
                "  securityContext:\n"
                "    runAsNonRoot: true\n"
                "    runAsUser: 10001\n"
                "  containers:\n"
                "    - name: app\n"
                "      image: example/app:1.0\n"
                "      securityContext:\n"
                "        allowPrivilegeEscalation: false\n"
                "        capabilities:\n"
                "          drop: [ALL]\n"
            )
        })
        self.assertEqual(result["findings"], [])
        self.assertNotIn("error", result)

    def test_multidocument_yaml_scans_workload_documents(self):
        result = self._scan({
            "k8s/multi.yaml": (
                "apiVersion: v1\n"
                "kind: Service\n"
                "metadata: {name: app}\n"
                "---\n"
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata: {name: app}\n"
                "spec:\n"
                "  hostNetwork: true\n"
                "  containers: [{name: app, image: example/app:1.0}]\n"
            )
        })
        self.assertIn(
            "k8s-host-network",
            {item["rule"] for item in result["findings"]},
        )

    def test_invalid_kubernetes_yaml_marks_container_scan_incomplete(self):
        result = self._scan({"k8s/deployment.yaml": "kind: [invalid"})
        self.assertIn("k8s-manifest-parse-error",
                      {item["rule"] for item in result["findings"]})
        self.assertIn("error", result)

    def test_workload_without_pod_spec_marks_scan_incomplete(self):
        result = self._scan({
            "k8s/deployment.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata: {name: broken}\n"
                "spec: {}\n"
            )
        })
        self.assertIn("k8s-manifest-invalid-shape",
                      {item["rule"] for item in result["findings"]})
        self.assertIn("error", result)

    def test_unhinted_generic_yaml_is_not_misclassified_as_kubernetes(self):
        result = self._scan({
            "config/app.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata: {name: app}\n"
                "spec: {hostNetwork: true}\n"
            )
        })
        self.assertEqual(result["files_scanned"], 0)
        self.assertEqual(result["findings"], [])


if __name__ == "__main__":
    unittest.main()
