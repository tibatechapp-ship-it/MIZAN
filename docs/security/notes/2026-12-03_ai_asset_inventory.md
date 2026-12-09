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
fail-visible. Directory traversal errors, limit hits, and read failures produce
`scan_state=partial` with explicit reasons and read-error paths, not a clean
result. Limits must be positive integers.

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
revision, license, and PURL remain marked as claims whose truth is not
independently verified. An optional `asset_hashes` map is compared with locally
computed SHA-256; a match is labelled only as
`matched-operator-supplied-digest-only`, not as publisher verification. A
mismatch blocks BOM generation.

## Optional Ed25519 manifest verification

The default installation stays lightweight. Install the optional extra only
when offline signature verification is required:

```bash
python -m pip install "mizan-engine[ai-provenance]"
mizan ai-assets . --bom reports/ai-models.cdx.json \
  --manifest .mizan/ai-models.json \
  --trusted-key /path/to/operator-trusted-ed25519-public.pem
```

The manifest may include:

```json
"signature": {
  "algorithm": "Ed25519",
  "value": "BASE64_SIGNATURE"
}
```

The signature is over the UTF-8 bytes of the manifest JSON with the
`signature` member omitted, serialized using sorted keys, compact separators
(`,` and `:`), and `ensure_ascii=false`. The public key is supplied separately
by the operator; a public key embedded only in the manifest is never trusted.
MIZAN records the SHA-256 fingerprint of the operator-pinned public key and
the signed payload. A verified signature authenticates the manifest bytes against that
operator-pinned key; it does **not** independently prove that a remote URL,
revision, publisher identity, or license is truthful. It also does not bind
local file contents unless the signed manifest includes an `asset_hashes`
entry for those files. The model component reports this distinction through
`mizan:provenance:asset-content-binding`: all assets bound, partially bound,
or signed paths only with content digests not signed. Expected asset digests
that match a verified signed manifest are labelled
`matched-signed-manifest-digest`.

Without `--trusted-key`, even a present signature is labelled
`present-not-verified`. A tampered manifest or invalid signature fails BOM
generation. Duplicate JSON object keys are rejected before signature
verification to prevent ambiguous manifest interpretation. No registry is
contacted and no key discovery or trust-on-first-use is performed. Every referenced asset must have
been hashed successfully by this scan, and a file cannot be assigned to
multiple models. Assets omitted from the manifest remain visible as file
components. The manifest is read only; the report/BOM are written only to
explicit output paths.

The BOM metadata records the source inventory scan state, candidate count,
hashed count, bytes hashed, and partial reasons. A partial scan is therefore
not presented as a complete inventory. The BOM serial identity also includes
the scan state and each candidate path/status so complete and partial scans
cannot silently share the same serial number.

## Explicit non-claims

- A filename extension is only an asset candidate, not proof of model semantics.
- SHA-256 establishes local byte identity only; it does not establish publisher,
  authenticity, trust, license, safety, or runtime use.
- Operator-supplied source/revision/license/PURL values are not independent
  provenance evidence and must not be treated as verified facts.
- No model is loaded, deserialized, executed, or uploaded; no network is used.
- This export is a CycloneDX 1.6 inventory with ML model components only where
  the operator explicitly supplies grouping metadata. Optional Ed25519
  verification authenticates the manifest against an operator-pinned key; it
  is not publisher attestation, independent provenance verification, or a
  model-safety verdict.

## Acceptance tests

Positive hash identity, ambiguous-extension exclusion, symlink handling,
per-file and total-byte caps, deterministic ordering, JSON serialization,
invalid-path refusal, CycloneDX structure, explicit model grouping,
unverified metadata labelling, and invalid manifest rejection are covered in
`tests/test_ai_assets.py` and `tests/test_ai_bom.py`.
