"""CycloneDX 1.6 AI/ML BOM export from explicitly grouped local assets.

Model identity and provenance fields are assertions supplied by the operator.
They are never promoted to verified provenance or publisher authenticity.
"""
from __future__ import annotations

from datetime import datetime, timezone
import base64
import hashlib
import json
import re
import uuid
from pathlib import Path
from urllib.parse import urlparse

SCHEMA = "mizan.ai-model-manifest.v1"
_CDX_SCHEMA = "https://cyclonedx.org/schema/bom-1.6.schema.json"
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_TRUSTED_KEY_BYTES = 16 * 1024


def _clean_text(value, field: str, *, max_length: int = 2048) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ValueError(f"{field} must be a non-empty string up to {max_length} chars")
    if any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} contains control characters")
    return value


def _reject_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key in AI model manifest: {key}")
        result[key] = value
    return result


def _load_manifest(path: str | Path) -> dict:
    try:
        with Path(path).open("rb") as handle:
            raw = handle.read(_MAX_MANIFEST_BYTES + 1)
        if len(raw) > _MAX_MANIFEST_BYTES:
            raise ValueError("AI model manifest exceeds the 1 MiB size limit")
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read AI model manifest: {type(exc).__name__}") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"manifest schema must be {SCHEMA}")
    models = data.get("models")
    if not isinstance(models, list):
        raise ValueError("manifest models must be a list")
    return data


def _verify_manifest_signature(manifest: dict, trusted_key_path: str | Path | None) -> dict:
    """Verify an Ed25519 manifest signature against an operator-pinned PEM key."""
    signature = manifest.get("signature")
    if trusted_key_path is None:
        return {"status": "present-not-verified" if signature else "not-present"}
    if not isinstance(signature, dict) or signature.get("algorithm") != "Ed25519":
        raise ValueError("trusted key supplied but manifest has no Ed25519 signature")
    encoded = signature.get("value")
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("manifest signature.value must be base64 text")
    try:
        signature_bytes = base64.b64decode(encoded, validate=True)
        with Path(trusted_key_path).open("rb") as key_file:
            key_bytes = key_file.read(_MAX_TRUSTED_KEY_BYTES + 1)
        if len(key_bytes) > _MAX_TRUSTED_KEY_BYTES:
            raise ValueError("trusted public key exceeds the 16 KiB size limit")
    except (ValueError, OSError) as exc:
        raise ValueError(f"invalid signature or trusted key input: {type(exc).__name__}") from exc
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ValueError(
            "Ed25519 verification requires the optional extra: pip install 'mizan-engine[ai-provenance]'"
        ) from exc
    try:
        public_key = serialization.load_pem_public_key(key_bytes)
    except (TypeError, ValueError) as exc:
        raise ValueError("trusted key must be a valid PEM public key") from exc
    if not isinstance(public_key, Ed25519PublicKey):
        raise ValueError("trusted key must be Ed25519")
    unsigned = dict(manifest)
    unsigned.pop("signature", None)
    payload = json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    try:
        public_key.verify(signature_bytes, payload)
    except InvalidSignature as exc:
        raise ValueError("AI model manifest signature verification failed") from exc
    key_der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {
        "status": "verified-ed25519",
        "trusted_key_sha256": hashlib.sha256(key_der).hexdigest(),
        "signed_payload_sha256": hashlib.sha256(payload).hexdigest(),
    }


def build_ai_bom(inventory: dict, manifest_path: str | Path | None = None,
                 trusted_key_path: str | Path | None = None) -> dict:
    """Build CycloneDX 1.6; optional Ed25519 verifies manifest claims, not origin truth."""
    if not isinstance(inventory, dict):
        raise ValueError("inventory must be an object")
    assets = inventory.get("assets")
    if not isinstance(assets, list):
        raise ValueError("inventory assets must be a list")
    hashed = {}
    for item in assets:
        if not isinstance(item, dict):
            raise ValueError("inventory assets must contain objects")
        if item.get("status") == "hashed":
            path = item.get("path")
            digest = item.get("sha256")
            if not isinstance(path, str) or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("hashed inventory item has invalid path or SHA-256")
            if path in hashed:
                raise ValueError(f"duplicate inventory asset path: {path}")
            hashed[path] = item

    if trusted_key_path and not manifest_path:
        raise ValueError("--trusted-key requires --manifest")
    manifest = _load_manifest(manifest_path) if manifest_path else {"models": []}
    signature_result = _verify_manifest_signature(manifest, trusted_key_path)
    signature_verified = signature_result["status"] == "verified-ed25519"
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

        signed_asset_digests = sum(
            1 for asset_path in paths if asset_path in expected_hashes
        )
        if not signature_verified:
            content_binding = "operator-manifest-claims-unverified"
        elif signed_asset_digests == len(paths):
            content_binding = "all-assets-bound-to-signed-sha256"
        elif signed_asset_digests:
            content_binding = "partially-bound-to-signed-sha256"
        else:
            content_binding = "signed-paths-only-content-digests-not-signed"

        properties = [
            {"name": "mizan:provenance:status",
             "value": "manifest-signature-verified" if signature_verified else "user-supplied-unverified"},
            {"name": "mizan:provenance:signature-status", "value": signature_result["status"]},
            {"name": "mizan:provenance:asset-content-binding", "value": content_binding},
        ]
        if signature_verified:
            properties.extend([
                {"name": "mizan:provenance:signature-algorithm", "value": "Ed25519"},
                {"name": "mizan:provenance:trusted-key-sha256",
                 "value": signature_result["trusted_key_sha256"]},
                {"name": "mizan:provenance:signed-payload-sha256",
                 "value": signature_result["signed_payload_sha256"]},
            ])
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
                properties.append({
                    "name": prop + ":claim-authentication",
                    "value": "signed-by-operator-trusted-key" if signature_verified else "unverified-operator-claim",
                })
                properties.append({
                    "name": prop + ":truth-status",
                    "value": "not-independently-verified",
                })
        if model.get("purl") is not None:
            purl = _clean_text(model["purl"], f"model {model_id}.purl")
            if not purl.startswith("pkg:"):
                raise ValueError(f"model {model_id}.purl must start with pkg:")
            properties.append({"name": "mizan:identity:purl-claim", "value": purl})
            properties.append({
                "name": "mizan:identity:purl-claim-authentication",
                "value": "signed-by-operator-trusted-key" if signature_verified else "unverified-operator-claim",
            })
            properties.append({"name": "mizan:identity:purl-truth-status", "value": "not-independently-verified"})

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
                 "value": "matched-signed-manifest-digest" if signature_verified
                 else "matched-operator-supplied-digest-only"},
            ])
        components.append({
            "type": "file",
            "bom-ref": file_ref,
            "name": Path(path).name,
            "hashes": [{"alg": "SHA-256", "content": asset["sha256"]}],
            "properties": props,
        })

    scan_state = inventory.get("scan_state", "unspecified")
    asset_inventory_identity = [
        {
            "path": item.get("path"),
            "status": item.get("status"),
            "sha256": item.get("sha256") if item.get("status") == "hashed" else None,
        }
        for item in sorted(assets, key=lambda value: str(value.get("path", "")))
    ]
    identity = json.dumps({
        "scan_state": scan_state,
        "assets": asset_inventory_identity,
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
                {"name": "mizan:inventory:scan-state", "value": str(scan_state)},
                {"name": "mizan:inventory:candidate-assets", "value": str(len(assets))},
                {"name": "mizan:inventory:hashed-assets", "value": str(len(hashed))},
                {"name": "mizan:inventory:bytes-hashed", "value": str(inventory.get("bytes_hashed", 0))},
                {"name": "mizan:inventory:partial-reasons",
                 "value": ",".join(inventory.get("partial_reasons", [])) or "none"},
                {"name": "mizan:model-groups", "value": str(model_count)},
                {"name": "mizan:provenance-policy",
                 "value": "Ed25519 manifest signature checked against operator-pinned key; source claims remain independently unverified"
                 if signature_verified else "operator-supplied claims are unverified"},
            ],
        },
        "components": sorted(components, key=lambda item: item["bom-ref"]),
        "dependencies": sorted(dependencies, key=lambda item: item["ref"]),
    }
    return bom


def write_ai_bom(inventory: dict, output: str | Path,
                 manifest_path: str | Path | None = None,
                 trusted_key_path: str | Path | None = None) -> dict:
    bom = build_ai_bom(inventory, manifest_path, trusted_key_path)
    Path(output).write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return bom
