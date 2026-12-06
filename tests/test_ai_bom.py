"""Tests for CycloneDX 1.6 AI/ML BOM generation and claim boundaries."""
import base64
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from mizan.ai_bom import SCHEMA, build_ai_bom, write_ai_bom


class AiBomTests(unittest.TestCase):
    def setUp(self):
        self.inventory = {
            "assets": [
                {"path": "models/weights.safetensors", "format": "safetensors",
                 "status": "hashed", "sha256": "a" * 64},
                {"path": "models/config.onnx", "format": "onnx",
                 "status": "hashed", "sha256": "b" * 64},
                {"path": "other/loose.gguf", "format": "gguf",
                 "status": "hashed", "sha256": "c" * 64},
                {"path": "skip/link.pt", "format": "pytorch-checkpoint",
                 "status": "skipped_symlink"},
            ]
        }
        self.temp = tempfile.TemporaryDirectory(prefix="mizan-ai-bom-")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def _manifest(self, models):
        path = self.root / "models.json"
        path.write_text(json.dumps({"schema": SCHEMA, "models": models}), encoding="utf-8")
        return path

    def test_inventory_only_bom_does_not_invent_model_identity(self):
        bom = build_ai_bom(self.inventory)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertFalse(any(c["type"] == "machine-learning-model" for c in bom["components"]))
        self.assertEqual(len([c for c in bom["components"] if c["type"] == "file"]), 3)

    def test_partial_inventory_state_is_preserved_in_bom_metadata_and_identity(self):
        complete = dict(self.inventory, scan_state="complete", bytes_hashed=12,
                        partial_reasons=[])
        partial = dict(self.inventory, scan_state="partial", bytes_hashed=12,
                       partial_reasons=["file_count_limit"])
        complete_bom = build_ai_bom(complete)
        partial_bom = build_ai_bom(partial)
        properties = {p["name"]: p["value"]
                      for p in partial_bom["metadata"]["properties"]}
        self.assertEqual(properties["mizan:inventory:scan-state"], "partial")
        self.assertEqual(properties["mizan:inventory:partial-reasons"], "file_count_limit")
        self.assertEqual(properties["mizan:inventory:hashed-assets"], "3")
        self.assertNotEqual(complete_bom["serialNumber"], partial_bom["serialNumber"])

    def test_explicit_model_group_emits_machine_learning_component_and_dependencies(self):
        manifest = self._manifest([{
            "id": "demo-model",
            "name": "Demo model",
            "version": "rev-123",
            "source_uri": "https://huggingface.co/example/demo",
            "revision": "1234567890abcdef",
            "license": "Apache-2.0",
            "purl": "pkg:generic/demo-model@rev-123",
            "asset_paths": ["models/weights.safetensors", "models/config.onnx"],
        }])
        bom = build_ai_bom(self.inventory, manifest)
        model = next(c for c in bom["components"] if c["type"] == "machine-learning-model")
        props = {p["name"]: p["value"] for p in model["properties"]}
        self.assertEqual(props["mizan:provenance:status"], "user-supplied-unverified")
        self.assertEqual(props["mizan:provenance:source-uri:claim-authentication"],
                         "unverified-operator-claim")
        self.assertEqual(props["mizan:provenance:source-uri:truth-status"],
                         "not-independently-verified")
        self.assertEqual(props["mizan:provenance:revision:truth-status"],
                         "not-independently-verified")
        self.assertEqual(props["mizan:provenance:claimed-license:truth-status"],
                         "not-independently-verified")
        dependency = next(d for d in bom["dependencies"] if d["ref"] == model["bom-ref"])
        self.assertEqual(len(dependency["dependsOn"]), 2)
        self.assertEqual(len([c for c in bom["components"] if c["type"] == "file"]), 3)

    def test_duplicate_json_keys_in_manifest_are_rejected(self):
        path = self.root / "duplicate-keys.json"
        path.write_text(
            '{"schema":"' + SCHEMA + '","schema":"' + SCHEMA + '","models":[]}',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            build_ai_bom(self.inventory, path)

    def test_manifest_cannot_assign_missing_or_unhashed_assets(self):
        manifest = self._manifest([{
            "id": "bad", "name": "Bad", "asset_paths": ["skip/link.pt"],
        }])
        with self.assertRaisesRegex(ValueError, "not hashed"):
            build_ai_bom(self.inventory, manifest)

    def test_duplicate_asset_assignment_is_rejected(self):
        manifest = self._manifest([
            {"id": "one", "name": "One", "asset_paths": ["models/weights.safetensors"]},
            {"id": "two", "name": "Two", "asset_paths": ["models/weights.safetensors"]},
        ])
        with self.assertRaisesRegex(ValueError, "more than one model"):
            build_ai_bom(self.inventory, manifest)

    def test_duplicate_model_ids_are_rejected(self):
        manifest = self._manifest([
            {"id": "same", "name": "First", "asset_paths": ["models/weights.safetensors"]},
            {"id": "same", "name": "Second", "asset_paths": ["models/config.onnx"]},
        ])
        with self.assertRaisesRegex(ValueError, "duplicate model id"):
            build_ai_bom(self.inventory, manifest)

    def test_malformed_asset_path_values_are_rejected(self):
        manifest = self._manifest([{
            "id": "bad-path", "name": "Bad path",
            "asset_paths": [{"path": "models/weights.safetensors"}],
        }])
        with self.assertRaisesRegex(ValueError, "non-empty strings"):
            build_ai_bom(self.inventory, manifest)

    def test_expected_digest_match_is_explicitly_limited_to_operator_digest(self):
        manifest = self._manifest([{
            "id": "digest-model", "name": "Digest model",
            "asset_paths": ["models/weights.safetensors"],
            "asset_hashes": {"models/weights.safetensors": "a" * 64},
        }])
        bom = build_ai_bom(self.inventory, manifest)
        component = next(c for c in bom["components"]
                         if c["type"] == "file"
                         and c["name"] == "weights.safetensors")
        props = {p["name"]: p["value"] for p in component["properties"]}
        self.assertEqual(
            props["mizan:provenance:expected-sha256-verification"],
            "matched-operator-supplied-digest-only",
        )

    def test_expected_digest_mismatch_is_rejected(self):
        manifest = self._manifest([{
            "id": "digest-mismatch", "name": "Mismatch",
            "asset_paths": ["models/weights.safetensors"],
            "asset_hashes": {"models/weights.safetensors": "0" * 64},
        }])
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            build_ai_bom(self.inventory, manifest)

    def test_source_url_must_be_https(self):
        manifest = self._manifest([{
            "id": "bad-url", "name": "Bad URL", "source_uri": "http://example.invalid/model",
            "asset_paths": ["models/weights.safetensors"],
        }])
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            build_ai_bom(self.inventory, manifest)

    def test_purl_must_be_explicit_package_url(self):
        manifest = self._manifest([{
            "id": "bad-purl", "name": "Bad PURL", "purl": "huggingface/model",
            "asset_paths": ["models/weights.safetensors"],
        }])
        with self.assertRaisesRegex(ValueError, "pkg:"):
            build_ai_bom(self.inventory, manifest)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),
                         "cryptography is an optional ai-provenance extra")
    def test_ed25519_signed_manifest_verifies_against_operator_pinned_key(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        manifest = {
            "schema": SCHEMA,
            "models": [{
                "id": "signed-model", "name": "Signed model",
                "source_uri": "https://huggingface.co/example/signed",
                "revision": "immutable-revision",
                "license": "Apache-2.0",
                "asset_paths": ["models/weights.safetensors"],
                "asset_hashes": {"models/weights.safetensors": "a" * 64},
            }],
        }
        payload = json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")
        private_key = Ed25519PrivateKey.generate()
        manifest["signature"] = {
            "algorithm": "Ed25519",
            "value": base64.b64encode(private_key.sign(payload)).decode("ascii"),
        }
        manifest_path = self.root / "signed-manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        key_path = self.root / "trusted-ed25519.pem"
        key_path.write_bytes(private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

        bom = build_ai_bom(self.inventory, manifest_path, key_path)
        model = next(c for c in bom["components"]
                     if c["type"] == "machine-learning-model")
        props = {p["name"]: p["value"] for p in model["properties"]}
        self.assertEqual(props["mizan:provenance:signature-status"], "verified-ed25519")
        self.assertEqual(props["mizan:provenance:asset-content-binding"],
                         "all-assets-bound-to-signed-sha256")
        self.assertEqual(props["mizan:provenance:source-uri:claim-authentication"],
                         "signed-by-operator-trusted-key")
        self.assertEqual(len(props["mizan:provenance:trusted-key-sha256"]), 64)
        file_component = next(c for c in bom["components"]
                              if c["type"] == "file"
                              and c["name"] == "weights.safetensors")
        file_props = {p["name"]: p["value"] for p in file_component["properties"]}
        self.assertEqual(file_props["mizan:provenance:expected-sha256-verification"],
                         "matched-signed-manifest-digest")

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),
                         "cryptography is an optional ai-provenance extra")
    def test_signed_manifest_without_asset_hashes_does_not_claim_content_binding(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        manifest = {"schema": SCHEMA, "models": [{
            "id": "signed-path-only", "name": "Signed path only",
            "asset_paths": ["models/weights.safetensors"],
        }]}
        payload = json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")
        private_key = Ed25519PrivateKey.generate()
        manifest["signature"] = {
            "algorithm": "Ed25519",
            "value": base64.b64encode(private_key.sign(payload)).decode("ascii"),
        }
        manifest_path = self.root / "signed-path-only.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        key_path = self.root / "trusted-ed25519.pem"
        key_path.write_bytes(private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
        bom = build_ai_bom(self.inventory, manifest_path, key_path)
        model = next(c for c in bom["components"]
                     if c["type"] == "machine-learning-model")
        props = {p["name"]: p["value"] for p in model["properties"]}
        self.assertEqual(props["mizan:provenance:signature-status"], "verified-ed25519")
        self.assertEqual(
            props["mizan:provenance:asset-content-binding"],
            "signed-paths-only-content-digests-not-signed",
        )

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),
                         "cryptography is an optional ai-provenance extra")
    def test_ed25519_signature_fails_after_manifest_tampering(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        manifest = {"schema": SCHEMA, "models": [{
            "id": "tampered", "name": "Original",
            "asset_paths": ["models/weights.safetensors"],
        }]}
        payload = json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")
        private_key = Ed25519PrivateKey.generate()
        manifest["signature"] = {
            "algorithm": "Ed25519",
            "value": base64.b64encode(private_key.sign(payload)).decode("ascii"),
        }
        manifest["models"][0]["name"] = "Tampered after signing"
        manifest_path = self.root / "tampered-manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        key_path = self.root / "trusted-ed25519.pem"
        key_path.write_bytes(private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            build_ai_bom(self.inventory, manifest_path, key_path)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"),
                         "cryptography is an optional ai-provenance extra")
    def test_signature_is_not_trusted_without_operator_pinned_key(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        manifest = {"schema": SCHEMA, "models": [{
            "id": "unsigned-trust", "name": "Claim only",
            "asset_paths": ["models/weights.safetensors"],
        }]}
        payload = json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")
        private_key = Ed25519PrivateKey.generate()
        manifest["signature"] = {
            "algorithm": "Ed25519",
            "value": base64.b64encode(private_key.sign(payload)).decode("ascii"),
        }
        manifest_path = self.root / "untrusted-signed-manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        bom = build_ai_bom(self.inventory, manifest_path)
        model = next(c for c in bom["components"]
                     if c["type"] == "machine-learning-model")
        props = {p["name"]: p["value"] for p in model["properties"]}
        self.assertEqual(props["mizan:provenance:signature-status"],
                         "present-not-verified")
        self.assertEqual(props["mizan:provenance:status"], "user-supplied-unverified")

    def test_bom_is_written_as_json(self):
        target = self.root / "ai-bom.json"
        bom = write_ai_bom(self.inventory, target)
        parsed = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(parsed["serialNumber"], bom["serialNumber"])
        self.assertEqual(parsed["specVersion"], "1.6")


    def test_manifest_size_limit_refuses_unbounded_input(self):
        manifest_path = self.root / "oversized-manifest.json"
        manifest_path.write_bytes(b" " * (1024 * 1024 + 1))
        with self.assertRaisesRegex(ValueError, "1 MiB size limit"):
            build_ai_bom(self.inventory, manifest_path)

    def test_inventory_asset_records_must_be_objects(self):
        with self.assertRaisesRegex(ValueError, "must contain objects"):
            build_ai_bom({"assets": [None]})

if __name__ == "__main__":
    unittest.main()
