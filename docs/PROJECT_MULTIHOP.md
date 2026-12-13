# Bounded multi-hop project call tracing (experimental)

The `mizan.project_multihop.analyze_project_multihop` API adds a separate,
conservative interprocedural Python analysis. It follows explicit top-level
absolute imports and direct calls, binds positional and keyword arguments to
declared parameters, and propagates a source through simple parameter-to-parameter
forwarding and straight-line local aliases.

The traversal is breadth-first and bounded by `max_files`, `max_depth`,
`max_nodes`, and `max_candidates`. Revisited call states are rejected and
reported as `call_cycle_detected`; exhausted budgets produce diagnostics and
a `partial` result. Ambiguous or unsupported bindings are not guessed.

The current slice deliberately does not model return values, branch-sensitive
joins, sanitizers, dynamic dispatch, relative/star/local imports, class method
dispatch, or runtime execution. A candidate is static evidence only:
`execution_performed=false`, `runtime_reachability=not_assessed`, and
`exploitability=not_assessed`.

Run the regression suite with:

```sh
python -m pytest tests/test_project_multihop.py
```
