"""Acceptance tests for the offline AI model-asset inventory."""
import hashlib
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stderr
from pathlib import Path

from mizan.ai_assets import _sha256_file, inventory_ai_assets, run_cli


class AiAssetInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="mizan-ai-assets-")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_hashes_supported_weight_files_without_loading_them(self):
        payload = b"opaque model bytes; never deserialize"
        target = self.root / "weights" / "model.safetensors"
        target.parent.mkdir()
        target.write_bytes(payload)
        report = inventory_ai_assets(self.root)
        self.assertEqual(report["scan_state"], "complete")
        self.assertEqual(report["assets_count"], 1)
        item = report["assets"][0]
        self.assertEqual(item["status"], "hashed")
        self.assertEqual(item["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(item["provenance_status"], "not-collected")
        self.assertFalse(report["execution_performed"])
        self.assertFalse(report["network_accessed"])
        self.assertFalse(report["file_contents_uploaded"])

    def test_ambiguous_bin_is_not_reported_as_a_model(self):
        (self.root / "artifact.bin").write_bytes(b"generic")
        report = inventory_ai_assets(self.root)
        self.assertEqual(report["assets_count"], 0)
        self.assertEqual(report["scan_state"], "complete")

    def test_size_limit_is_visible_and_makes_inventory_partial(self):
        (self.root / "large.gguf").write_bytes(b"123456")
        report = inventory_ai_assets(self.root, max_file_bytes=5)
        self.assertEqual(report["scan_state"], "partial")
        self.assertIn("file_size_limit", report["partial_reasons"])
        self.assertEqual(report["assets"][0]["status"], "skipped_file_size_limit")

    def test_hash_helper_enforces_actual_open_file_byte_budget(self):
        target = self.root / "oversized.safetensors"
        target.write_bytes(b"123456")
        with self.assertRaisesRegex(OSError, "byte budget"):
            _sha256_file(target, max_bytes=5)

    def test_total_hash_budget_is_visible(self):
        (self.root / "a.onnx").write_bytes(b"1234")
        (self.root / "b.pt").write_bytes(b"5678")
        report = inventory_ai_assets(self.root, max_total_bytes=4)
        self.assertEqual(report["scan_state"], "partial")
        self.assertIn("total_hash_budget", report["partial_reasons"])
        self.assertEqual(report["hashed_count"], 1)

    def test_symlink_is_never_followed(self):
        target = self.root / "outside.safetensors"
        target.write_bytes(b"secret bytes")
        link = self.root / "link.safetensors"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable on this platform")
        report = inventory_ai_assets(self.root)
        item = next(x for x in report["assets"] if x["path"] == "link.safetensors")
        self.assertEqual(item["status"], "skipped_symlink")

    def test_output_is_deterministic_and_json_serializable(self):
        (self.root / "b.pt").write_bytes(b"b")
        (self.root / "a.gguf").write_bytes(b"a")
        first = inventory_ai_assets(self.root)
        second = inventory_ai_assets(self.root)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        self.assertEqual([x["path"] for x in first["assets"]], ["a.gguf", "b.pt"])

    def test_traversal_entry_limit_bounds_non_asset_tree(self):
        for index in range(10):
            (self.root / f"ordinary-{index}.txt").write_text("not a model")
        report = inventory_ai_assets(self.root, max_entries=3)
        self.assertEqual(report["entries_visited"], 3)
        self.assertEqual(report["scan_state"], "partial")
        self.assertIn("traversal_entry_limit", report["partial_reasons"])
        self.assertEqual(report["assets_count"], 0)

    def test_file_count_limit_also_bounds_symlink_records(self):
        target = self.root / "target"
        target.write_bytes(b"target")
        first = self.root / "a.safetensors"
        second = self.root / "b.gguf"
        try:
            first.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable on this platform")
        try:
            second.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable on this platform")
        report = inventory_ai_assets(self.root, max_files=1)
        self.assertEqual(report["assets_count"], 1)
        self.assertEqual(report["assets"][0]["status"], "skipped_symlink")
        self.assertIn("file_count_limit", report["partial_reasons"])

    def test_trusted_key_requires_manifest_and_bom(self):
        error = io.StringIO()
        with redirect_stderr(error):
            result = run_cli(str(self.root), trusted_key="trusted.pem")
        self.assertEqual(result, 2)
        self.assertIn("--trusted-key requires both --manifest and --bom",
                      error.getvalue())

    def test_invalid_directory_refused(self):
        with self.assertRaises(ValueError):
            inventory_ai_assets(self.root / "missing")


    def test_limits_must_be_positive_integers(self):
        with self.assertRaisesRegex(ValueError, "max_files"):
            inventory_ai_assets(self.root, max_files=True)
        with self.assertRaisesRegex(ValueError, "max_file_bytes"):
            inventory_ai_assets(self.root, max_file_bytes=0)
        with self.assertRaisesRegex(ValueError, "max_total_bytes"):
            inventory_ai_assets(self.root, max_total_bytes=1.5)
        with self.assertRaisesRegex(ValueError, "max_entries"):
            inventory_ai_assets(self.root, max_entries=0)

    def test_directory_walk_errors_make_inventory_partial(self):
        def failing_walk(root, *, followlinks=False, onerror=None):
            if onerror is not None:
                onerror(PermissionError(13, "permission denied", str(self.root / "blocked")))
            yield str(root), [], []

        with patch("mizan.ai_assets.os.scandir", side_effect=PermissionError(
            13, "permission denied", str(self.root / "blocked")
        )):
            report = inventory_ai_assets(self.root)
        self.assertEqual(report["scan_state"], "partial")
        self.assertIn("directory_read_error", report["partial_reasons"])
        self.assertEqual(report["read_errors"][0]["error_type"], "PermissionError")
        self.assertIn(str(self.root), report["read_errors"][0]["path"])

    def test_top_level_cli_command_writes_inventory(self):
        from mizan.cli import main as cli_main

        (self.root / "model.safetensors").write_bytes(b"opaque model bytes")
        output = self.root / "reports" / "inventory.json"
        output.parent.mkdir()
        result = cli_main([
            "ai-assets", str(self.root), "--output", str(output)
        ])
        self.assertEqual(result, 0)
        report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], "mizan.ai-assets.v1")
        self.assertEqual(report["assets"][0]["path"], "model.safetensors")

    def test_output_write_failure_returns_incomplete_exit(self):
        error = io.StringIO()
        output = self.root / "missing" / "inventory.json"
        with redirect_stderr(error):
            result = run_cli(str(self.root), out=str(output))
        self.assertEqual(result, 2)
        self.assertIn("unable to write inventory output", error.getvalue())

if __name__ == "__main__":
    unittest.main()
