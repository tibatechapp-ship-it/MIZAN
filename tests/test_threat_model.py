"""Tests for the evidence-aware project threat-model contract."""
import tempfile
import unittest
from pathlib import Path

from mizan.threat_model import (
    SCHEMA_ID, initialize_threat_model, load_and_validate_threat_model,
    new_threat_model, validate_threat_model,
)


class ThreatModelTests(unittest.TestCase):
    def test_scaffold_is_empty_and_does_not_invent_facts(self):
        with tempfile.TemporaryDirectory() as tmp:
            model = new_threat_model(tmp)
        self.assertEqual(model["schema"], SCHEMA_ID)
        self.assertEqual(model["status"], "draft")
        for key in ("actors", "assets", "entry_points", "trust_boundaries", "scenarios"):
            self.assertEqual(model[key], [])
        self.assertEqual(validate_threat_model(model), [])

    def test_initialize_creates_default_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = initialize_threat_model(tmp)
            self.assertEqual(path, Path(tmp) / ".mizan" / "threat-model.json")
            self.assertTrue(path.is_file())
            self.assertEqual(load_and_validate_threat_model(path)["status"], "draft")

    def test_initialize_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = initialize_threat_model(tmp)
            before = path.read_bytes()
            with self.assertRaises(FileExistsError):
                initialize_threat_model(tmp)
            self.assertEqual(path.read_bytes(), before)

    def test_scenario_requires_existing_entry_point_and_asset(self):
        model = new_threat_model(".")
        model["scenarios"] = [{
            "id": "THR-001", "title": "Unauthorized object read",
            "attacker": "authenticated low-privilege user",
            "entry_point_id": "EP-UNKNOWN", "asset_id": "ASSET-UNKNOWN",
            "security_invariant": "users may read only their own records",
            "impact": "cross-tenant data disclosure", "state": "hypothesis",
            "evidence": [],
        }]
        errors = validate_threat_model(model)
        self.assertTrue(any("entry_point_id does not reference" in e for e in errors))
        self.assertTrue(any("asset_id does not reference" in e for e in errors))

    def test_valid_scenario_references_declared_entities(self):
        model = new_threat_model(".")
        model["entry_points"] = [{
            "id": "EP-API", "name": "API route", "description": "Public API route",
            "evidence": [{"path": "src/api.py", "line_start": 10, "line_end": 12}],
        }]
        model["assets"] = [{
            "id": "AS-DATA", "name": "Tenant records", "description": "Tenant-owned data",
            "evidence": [{"path": "src/models.py", "symbol": "TenantRecord"}],
        }]
        model["scenarios"] = [{
            "id": "THR-001", "title": "Cross-tenant read",
            "attacker": "authenticated user", "entry_point_id": "EP-API",
            "asset_id": "AS-DATA", "security_invariant": "tenant isolation",
            "impact": "unauthorized disclosure", "state": "hypothesis",
            "evidence": [{"path": "src/api.py", "line_start": 10}],
        }]
        self.assertEqual(validate_threat_model(model), [])

    def test_evidence_path_traversal_is_rejected(self):
        model = new_threat_model(".")
        model["assets"] = [{
            "id": "AS-1", "name": "asset", "description": "desc",
            "evidence": [{"path": "../../outside.py"}],
        }]
        self.assertTrue(any("safe relative path" in e for e in validate_threat_model(model)))

    def test_windows_absolute_evidence_path_is_rejected(self):
        model = new_threat_model(".")
        model["assets"] = [{
            "id": "AS-2", "name": "asset", "description": "desc",
            "evidence": [{"path": "C:/outside.py"}],
        }]
        self.assertTrue(any("safe relative path" in e for e in validate_threat_model(model)))

    def test_duplicate_ids_are_rejected(self):
        model = new_threat_model(".")
        item = {"id": "ACT-1", "name": "user", "description": "actor", "evidence": []}
        model["actors"] = [item, dict(item)]
        self.assertTrue(any("duplicated" in e for e in validate_threat_model(model)))

    def test_boolean_is_not_accepted_as_schema_version_integer(self):
        model = new_threat_model(".")
        model["version"] = True
        self.assertTrue(any("version must equal 1" in e for e in validate_threat_model(model)))

    def test_scenario_evidence_rejects_reversed_line_range(self):
        model = new_threat_model(".")
        model["entry_points"] = [{
            "id": "EP-1", "name": "entry", "description": "entry",
            "evidence": [],
        }]
        model["assets"] = [{
            "id": "AS-1", "name": "asset", "description": "asset",
            "evidence": [],
        }]
        model["scenarios"] = [{
            "id": "THR-1", "title": "scenario", "attacker": "attacker",
            "entry_point_id": "EP-1", "asset_id": "AS-1",
            "security_invariant": "invariant", "impact": "impact",
            "state": "hypothesis",
            "evidence": [{
                "path": "src/app.py", "line_start": 20, "line_end": 10,
            }],
        }]
        self.assertTrue(any(
            "line_end must be >= line_start" in e
            for e in validate_threat_model(model)
        ))

    def test_malformed_json_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "threat-model.json"
            path.write_text("{", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_and_validate_threat_model(path)


if __name__ == "__main__":
    unittest.main()
