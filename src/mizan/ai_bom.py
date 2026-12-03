"""CycloneDX 1.6 AI/ML BOM export from explicitly grouped local assets.

Model identity and provenance fields are assertions supplied by the operator.
They are never promoted to verified provenance or publisher authenticity.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
import uuid
from pathlib import Path
from urllib.parse import urlparse

SCHEMA = "mizan.ai-model-manifest.v1"
_CDX_SCHEMA = "https://cyclonedx.org/schema/bom-1.6.schema.json"
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _clean_text(value, field: str, *, max_length: int = 2048) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ValueError(f"{field} must be a non-empty string up to {max_length} chars")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} contains control characters")
    return value


def _load_manifest(path: str | Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read AI model manifest: {type(exc).__name__}") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"manifest schema must be {SCHEMA}")
    models = data.get("models")
    if not isinstance(models, list):
        raise ValueError("manifest models must be a list")
    return data


def build_ai_bom(inventory: dict, manifest_path: str | Path | None = None) -> dict:
    """Build a CycloneDX 1.6 BOM; only explicit manifest groups become ML models."""
    assets = inventory.get("assets")
    if not isinstance(assets, list):
        raise ValueError("inventory assets must be a list")
    hashed = {}
    for item in assets:
        if item.get("status") == "hashed":
            path = item.get("path")
            digest = item.get("sha256")
            if not isinstance(path, str) or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("hashed inventory item has invalid path or SHA-256")
            if path in hashed:
                raise ValueError(f"duplicate inventory asset path: {path}")
            hashed[path] = item

    manifest = _load_manifest(manifest_path) if manifest_path else {"models": []}
    assigned: dict[str, str] = {}
    expected_hashes: dict[str, str] = {}
    model_ids = set()
    components = []
    dependencies = []
    model_count = 0

    for model in manifest["models"]:
        if not isinstance(model, dict):
            raise ValueError("each manifest model must be an object")
        model_id = _clean_text(model.get("id"), "model.id", max_length=128)
        if not _ID.fullmatch(model_id):
            raise ValueError(f"invalid model id: {model_id!r}")
        if model_id in model_ids:
            raise ValueError(f"duplicate model id: {model_id}")
        model_ids.add(model_id)
        name = _clean_text(model.get("name"), f"model {model_id}.name")
        paths = model.get("asset_paths")
        if not isinstance(paths, list) or not paths:
            raise ValueError(f"model {model_id} must list at least one asset_path")
        if any(not isinstance(asset_path, str) or not asset_path for asset_path in paths):
            raise ValueError(f"model {model_id} asset_paths must contain non-empty strings")
        if len(set(paths)) != len(paths):
            raise ValueError(f"model {model_id} repeats an asset_path")
        file_refs = []
        model_hashes = model.get("asset_hashes", {})
        if not isinstance(model_hashes, dict):
            raise ValueError(f"model {model_id}.asset_hashes must be an object")
        if any(path not in paths for path in model_hashes):
            raise ValueError(f"model {model_id}.asset_hashes contains a path outside asset_paths")
        for asset_path in paths:
            if asset_path not in hashed:
                raise ValueError(f"model {model_id} references an asset not hashed by this scan: {asset_path!r}")
            if asset_path in assigned:
                raise ValueError(f"asset assigned to more than one model: {asset_path}")
            assigned[asset_path] = model_id
            asset = hashed[asset_path]
            expected = model_hashes.get(asset_path)
            if expected is not None:
                if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
                    raise ValueError(f"model {model_id} has invalid expected SHA-256 for {asset_path}")
                if expected.lower() != asset["sha256"].lower():
                    raise ValueError(f"model {model_id} expected SHA-256 mismatch for {asset_path}")
                expected_hashes[asset_path] = expected.lower()
            file_ref = "mizan:file:" + hashlib.sha256(asset_path.encode("utf-8")).hexdigest()
            file_refs.append(file_ref)

        properties = [
            {"name": "mizan:provenance:status", "value": "user-supplied-unverified"},
        ]
        for field, prop in (
            ("source_uri", "mizan:provenance:source-uri"),
            ("revision", "mizan:provenance:revision"),
            ("license", "mizan:provenance:claimed-license"),
        ):
            if model.get(field) is not None:
                value = _clean_text(model[field], f"model {model_id}.{field}")
                if field == "source_uri":
                    parsed = urlparse(value)
                    if parsed.scheme != "https" or not parsed.netloc:
                        raise ValueError(f"model {model_id}.source_uri must be an HTTPS URL")
                if field == "revision" and len(value) > 256:
                    raise ValueError(f"model {model_id}.revision is too long")
                properties.append({"name": prop, "value": value})
                properties.append({"name": prop + ":verification", "value": "not-verified"})
        if model.get("purl") is not None:
            purl = _clean_text(model["purl"], f"model {model_id}.purl")
            if not purl.startswith("pkg:"):
                raise ValueError(f"model {model_id}.purl must start with pkg:")
            properties.append({"name": "mizan:identity:purl-claim", "value": purl})
            properties.append({"name": "mizan:identity:purl-verification", "value": "not-verified"})

        model_ref = "mizan:model:" + model_id
        component = {
            "type": "machine-learning-model",
            "bom-ref": model_ref,
            "name": name,
            "properties": properties,
        }
        if model.get("version") is not None:
            component["version"] = _clean_text(model["version"], f"model {model_id}.version", max_length=256)
        components.append(component)
        dependencies.append({"ref": model_ref, "dependsOn": sorted(file_refs)})
        model_count += 1

    for path, asset in sorted(hashed.items()):
        file_ref = "mizan:file:" + hashlib.sha256(path.encode("utf-8")).hexdigest()
        props = [
            {"name": "mizan:asset:path", "value": path},
            {"name": "mizan:asset:format", "value": str(asset.get("format", "unknown"))},
            {"name": "mizan:asset:provenance-status", "value": "not-collected"},
        ]
        if path in expected_hashes:
            props.extend([
                {"name": "mizan:provenance:expected-sha256", "value": expected_hashes[path]},
                {"name": "mizan:provenance:expected-sha256-verification",
                 "value": "matched-operator-supplied-digest-only"},
            ])
        components.append({
            "type": "file",
            "bom-ref": file_ref,
            "name": Path(path).name,
            "hashes": [{"alg": "SHA-256", "content": asset["sha256"]}],
            "properties": props,
        })

    identity = json.dumps({
        "assets": [(item["path"], item["sha256"])
                   for item in sorted(hashed.values(), key=lambda x: x["path"])],
        "models": manifest["models"],
    }, sort_keys=True, ensure_ascii=False)
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "mizan-ai-bom:" + hashlib.sha256(identity.encode()).hexdigest())
    bom = {
        "$schema": _CDX_SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(serial),
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "properties": [
                {"name": "mizan:classification", "value": "AI/ML asset inventory"},
                {"name": "mizan:model-groups", "value": str(model_count)},
                {"name": "mizan:provenance-policy", "value": "operator-supplied claims are unverified"},
            ],
        },
        "components": sorted(components, key=lambda item: item["bom-ref"]),
        "dependencies": sorted(dependencies, key=lambda item: item["ref"]),
    }
    return bom


def write_ai_bom(inventory: dict, output: str | Path,
                 manifest_path: str | Path | None = None) -> dict:
    bom = build_ai_bom(inventory, manifest_path)
    Path(output).write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return bom
