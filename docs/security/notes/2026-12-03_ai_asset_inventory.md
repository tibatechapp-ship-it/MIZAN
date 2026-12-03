# AI model asset inventory — 2026-12-03

## Why this wave exists

The Python analyzer already covers several AI-related code patterns:
`hf-trust-remote-code`, `hf-unpinned-download`, `torch-unsafe-load`,
`ai-dangerous-deserialization`, and literal provider-key candidates through
`hardcoded-secret-candidate`. This wave deliberately does not duplicate them.

The missing foundational capability is a local inventory of model-weight files
with stable byte identity. Existing dependency SBOM inventory is package-centric;
it does not enumerate opaque model artifacts checked into a repository.

## Implemented scope

`mizan ai-assets [PATH] [--output FILE]` emits `mizan.ai-assets.v1` JSON.
It is offline and read-only. Recognized formats are safetensors, GGUF/GGML,
ONNX, PyTorch checkpoints, HDF5, TensorFlow Lite/GraphDef, Core ML, and
TensorRT artifacts. Generic `.bin` is excluded as ambiguous.

For each successfully read asset it records repository-relative path, format,
byte size, SHA-256, and `provenance_status=not-collected`. Hashing is streamed,
symlinks are not followed, and file-count/per-file/total-byte limits are
fail-visible. Limit or read failures produce `scan_state=partial`, not a
clean result.

## CycloneDX 1.6 AI/ML BOM export

The command can also export a CycloneDX 1.6 BOM:

```bash
mizan ai-assets . --bom reports/ai-models.cdx.json
mizan ai-assets . --output reports/ai-assets.json --bom reports/ai-models.cdx.json --manifest .mizan/ai-models.json
```

Without a manifest, hashed artifacts are represented as CycloneDX `file`
components. MIZAN does **not** infer that a directory or collection of weight
files is a named model.

An optional operator-supplied manifest can explicitly group hashed paths into
`machine-learning-model` components:

```json
{
  "schema": "mizan.ai-model-manifest.v1",
  "models": [
    {
      "id": "local-qwen",
      "name": "Local Qwen model",
      "version": "revision-or-release",
      "source_uri": "https://huggingface.co/organization/model",
      "revision": "immutable-revision-claimed-by-operator",
      "license": "Apache-2.0",
      "purl": "pkg:generic/organization/model@revision",
      "asset_paths": ["models/model.safetensors", "models/config.json"],
      "asset_hashes": {
        "models/model.safetensors": "replace-with-64-character-sha256"
      }
    }
  ]
}
```

The model grouping and all metadata above are supplied claims. Source URI,
revision, license, and PURL are explicitly marked `not-verified` in the BOM.
An optional `asset_hashes` map is compared with locally computed SHA-256;
a match is labelled only as `matched-operator-supplied-digest-only`, not as
signature or publisher verification. A mismatch blocks BOM generation.
MIZAN does not contact registries, verify signatures, validate publisher
identity, or certify license compliance. Every referenced asset must have
been hashed successfully by this scan, and a file cannot be assigned to
multiple models. Assets omitted from the manifest remain visible as file
components. The manifest is read only; the report/BOM are written only to
explicit output paths.

## Explicit non-claims

- A filename extension is only an asset candidate, not proof of model semantics.
- SHA-256 establishes local byte identity only; it does not establish publisher,
  authenticity, trust, license, safety, or runtime use.
- Operator-supplied source/revision/license/PURL values are not independent
  provenance evidence and must not be treated as verified facts.
- No model is loaded, deserialized, executed, or uploaded; no network is used.
- This export is a CycloneDX 1.6 inventory with ML model components only where
  the operator explicitly supplies grouping metadata. It is not a provenance
  attestation, signature verification, or model-safety verdict.

## Acceptance tests

Positive hash identity, ambiguous-extension exclusion, symlink handling,
per-file and total-byte caps, deterministic ordering, JSON serialization,
invalid-path refusal, CycloneDX structure, explicit model grouping,
unverified metadata labelling, and invalid manifest rejection are covered in
`tests/test_ai_assets.py` and `tests/test_ai_bom.py`.
