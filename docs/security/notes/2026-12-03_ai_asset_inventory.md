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

## Explicit non-claims

- A filename extension is only an asset candidate, not proof of model semantics.
- SHA-256 establishes local byte identity only; it does not establish publisher,
  authenticity, trust, license, safety, or runtime use.
- No remote origin, signature, model card, revision, or registry identity is
  guessed. Those require a later provenance-evidence adapter.
- No model is loaded, deserialized, executed, or uploaded; no network is used.
- This is not yet a CycloneDX AI-BOM export. It is a bounded evidence primitive
  intended to inform a later versioned AI-BOM contract.

## Acceptance tests

Positive hash identity, ambiguous-extension exclusion, symlink handling,
per-file and total-byte caps, deterministic ordering, JSON serialization, and
invalid-path refusal are covered in `tests/test_ai_assets.py`.
