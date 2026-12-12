# Project Intelligence CLI

## Command

```bash
mizan project-intel . --output mizan-project-intel.json
```

The command builds the existing Unified Intelligence Graph from a local source tree. It is read-only: it does not import or execute project modules, start services, make network requests, or modify inspected source files.

## Scope

- Python `.py` and stub `.pyi` files only.
- Hidden directories and common generated/vendor directories are excluded.
- Symlinked directories are not traversed; symlinked source files are skipped.
- Source files must decode as UTF-8.
- The graph preserves source digests, node/edge identities, static evidence, and diagnostics.
- Project-surface inventory and interprocedural transfers remain static candidates. They do not prove route registration, runtime reachability, execution, authorization effectiveness, or exploitability.

## Resource limits

Defaults:
- `--max-files 5000`
- `--max-file-bytes 2000000`
- `--max-total-bytes 50000000`

All limits must be positive integers. Skipped or unreadable files are reported as collection diagnostics. The command returns exit code 2 when collection or graph analysis is incomplete; exit code 0 means the indexed supported-source set was processed without known gaps, not that the project is secure.

## Output

The JSON document contains the graph schema, graph digest, nodes, edges, evidence, source digests, execution/runtime boundary fields, and collection metadata. The output is deterministic for an unchanged source tree and identical options.

## Example

```bash
mizan project-intel ./service \
  --max-files 3000 \
  --max-file-bytes 1000000 \
  --max-total-bytes 30000000 \
  --output service-intelligence.json
```
