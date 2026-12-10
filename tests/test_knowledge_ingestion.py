"""Tests for rights-gated MIZAN knowledge ingestion."""
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from mizan.cli import main as mizan_main
from mizan.knowledge_ingestion import (
    KnowledgeIngestionError,
    RightsGateError,
    ingest_file,
    load_source_registry,
    merge_record_indexes,
    sha256_file,
    _iter_json_records,
)


def registry(rights_status="approved_for_mizan"):
    return {
        "schema": "mizan.knowledge-source-registry.v1",
        "sources": [{
            "source_id": "fixture-source",
            "name": "Fixture",
            "url": "https://example.invalid/dataset",
            "declared_license": "MIT",
            "rights_status": rights_status,
            "ingestion_mode": "content_review_after_file_level_license_check",
        }],
    }


class KnowledgeIngestionTests(unittest.TestCase):
    def test_rights_gate_blocks_unapproved_source_even_with_flag(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records.jsonl"
            path.write_text('{"a":1}\n', encoding="utf-8")
            with self.assertRaises(RightsGateError):
                ingest_file(path, "fixture-source", registry("per_record_review_required"),
                            rights_approved=True)

    def test_rights_gate_requires_explicit_approval(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records.json"
            path.write_text('[{"a":1}]', encoding="utf-8")
            with self.assertRaises(RightsGateError):
                ingest_file(path, "fixture-source", registry())

    def test_jsonl_manifest_deduplicates_without_storing_raw_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records.jsonl"
            path.write_text('{"secret":"do-not-copy"}\n{"secret":"do-not-copy"}\n',
                            encoding="utf-8")
            manifest = ingest_file(path, "fixture-source", registry(), rights_approved=True)
            self.assertEqual(2, manifest["summary"]["records_seen"])
            self.assertEqual(1, manifest["summary"]["unique_records"])
            self.assertEqual(1, manifest["summary"]["duplicate_records"])
            self.assertNotIn("do-not-copy", json.dumps(manifest))
            self.assertFalse(manifest["interpretation"]["raw_record_content_stored"])

    def test_jsonl_rejects_oversized_line_before_decoding(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records.jsonl"
            path.write_bytes(b'{"value":"' + b"x" * 4096 + b'"}\n')
            with self.assertRaisesRegex(KnowledgeIngestionError, "max_record_bytes"):
                ingest_file(path, "fixture-source", registry(), rights_approved=True,
                            max_record_bytes=64)

    def test_json_document_is_bounded_before_json_parser_runs(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records.json"
            path.write_bytes(b'{"value":"' + b"x" * 4096 + b'"}')
            with patch("mizan.knowledge_ingestion.json.loads",
                       side_effect=AssertionError("parser must not run")):
                with self.assertRaisesRegex(KnowledgeIngestionError,
                                            "JSON document exceeds max_record_bytes"):
                    ingest_file(path, "fixture-source", registry(),
                                rights_approved=True, max_record_bytes=64)

    def test_parquet_content_ingestion_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records.parquet"
            path.write_bytes(b"parquet payload is not decoded by this path")
            with self.assertRaisesRegex(KnowledgeIngestionError,
                                        "Parquet content ingestion is disabled"):
                ingest_file(path, "fixture-source", registry(),
                            rights_approved=True, max_record_bytes=64)

    def test_manifest_hash_and_records_use_same_open_file_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records.jsonl"
            original = b'{"id":"original"}\n'
            replacement = b'{"id":"replacement"}\n'
            path.write_bytes(original)
            from mizan import knowledge_ingestion as ingestion
            canonicalize = ingestion._canonical_bytes
            changed = False

            def replace_path_once(record):
                nonlocal changed
                if not changed:
                    changed = True
                    replacement_path = path.with_suffix(".new")
                    replacement_path.write_bytes(replacement)
                    replacement_path.replace(path)
                return canonicalize(record)

            with patch("mizan.knowledge_ingestion._canonical_bytes",
                       side_effect=replace_path_once):
                with self.assertRaisesRegex(
                    KnowledgeIngestionError, "file changed while ingesting"
                ):
                    ingest_file(path, "fixture-source", registry(),
                                rights_approved=True)
            # Atomic path replacement must fail closed: no manifest may combine
            # records from the opened inode with metadata from the replacement.
            self.assertTrue(changed)
            self.assertEqual(replacement, path.read_bytes())

    def test_json_array_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records.json"
            path.write_text('[{"id":1},{"id":2}]', encoding="utf-8")
            manifest = ingest_file(path, "fixture-source", registry(), rights_approved=True)
            self.assertEqual(2, manifest["summary"]["unique_records"])

    def test_cross_source_duplicate_keeps_both_provenance_records(self):
        digest = "a" * 64
        merged = merge_record_indexes(
            [{"record_sha256": digest, "source_id": "source-a",
              "source_path": "a.jsonl", "source_record_index": 1,
              "license_evidence": "MIT", "rights_status": "approved_for_mizan"}],
            [{"record_sha256": digest, "source_id": "source-b",
              "source_path": "b.jsonl", "source_record_index": 9,
              "license_evidence": "Apache-2.0", "rights_status": "approved_for_mizan"}],
        )
        self.assertEqual(1, len(merged))
        self.assertEqual(2, len(merged[0]["observed_in"]))

    def test_invalid_limits_and_symlinks_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "records.json"
            path.write_text('{"ok":true}', encoding="utf-8")
            with self.assertRaises(KnowledgeIngestionError):
                ingest_file(path, "fixture-source", registry(), rights_approved=True,
                            max_records=0)
            link = root / "link.json"
            try:
                link.symlink_to(path)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(KnowledgeIngestionError):
                ingest_file(link, "fixture-source", registry(), rights_approved=True)
            with self.assertRaises(KnowledgeIngestionError):
                sha256_file(link)

    def test_source_registry_is_bounded_before_json_parsing(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "registry.json"
            path.write_bytes(b" " * (1024 * 1024 + 1))
            with patch("mizan.knowledge_ingestion.json.loads",
                       side_effect=AssertionError("parser must not run")):
                with self.assertRaisesRegex(KnowledgeIngestionError,
                                            "source registry exceeds"):
                    load_source_registry(path)

    def test_registry_rejects_duplicate_ids_and_invalid_urls(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "registry.json"
            data = registry()
            data["sources"].append(dict(data["sources"][0]))
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(KnowledgeIngestionError):
                load_source_registry(path)

            valid = root / "valid-registry.json"
            valid.write_text(json.dumps(registry()), encoding="utf-8")
            link = root / "registry-link.json"
            try:
                link.symlink_to(valid)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(KnowledgeIngestionError):
                load_source_registry(link)

    def test_parser_enforces_actual_total_file_byte_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "source.jsonl"
            path.write_bytes(b'{"a":1}\n{"b":2}\n')
            with self.assertRaisesRegex(KnowledgeIngestionError, "max_file_bytes"):
                list(_iter_json_records(
                    path, max_record_bytes=64, max_records=10, max_file_bytes=8
                ))

    def test_file_hash_enforces_actual_byte_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "source.jsonl"
            path.write_bytes(b'{"a":1}\n' * 4)
            with self.assertRaisesRegex(KnowledgeIngestionError, "max_file_bytes"):
                sha256_file(path, max_bytes=8)
            self.assertEqual(64, len(sha256_file(path, max_bytes=64)))

    def test_json_document_within_limit_is_still_ingested(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records.json"
            path.write_text('[{"id":1},{"id":2}]', encoding="utf-8")
            manifest = ingest_file(path, "fixture-source", registry(),
                                   rights_approved=True, max_record_bytes=64)
            self.assertEqual(2, manifest["summary"]["unique_records"])

    def test_mizan_cli_exposes_rights_gated_ingestion(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data = root / "records.jsonl"
            data.write_text('{"id":"fixture"}\n', encoding="utf-8")
            source_registry = root / "registry.json"
            source_registry.write_text(json.dumps(registry()), encoding="utf-8")
            output = root / "manifest.json"
            result = mizan_main([
                "knowledge-ingest", str(data),
                "--source-id", "fixture-source",
                "--registry", str(source_registry),
                "--rights-approved", "--output", str(output),
            ])
            self.assertIsNone(result)
            manifest = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(1, manifest["summary"]["unique_records"])


if __name__ == "__main__":
    unittest.main()
