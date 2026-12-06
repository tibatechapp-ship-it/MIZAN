# Python attack-path analysis — first slice

## Purpose

`mizan.attack-path-analysis.v1` is an evidence-first, read-only analysis
contract for narrow Python source-to-sink candidates. This first slice is an
isolated analysis API; it does not alter existing scanner findings or severity.

The JSON contract is published at `docs/schemas/mizan-attack-path-analysis.v1.json`. The separate read-only import index is documented in `docs/PYTHON_MODULE_INDEX.md`; it resolves explicit symbols but does not yet propagate taint across files.

## Supported scope

- Python AST input only.
- `input()`, `sys.argv`, recognized `request.<data-attribute>` expressions, and `parse_args()` calls on variables directly initialized with the explicit Flask-RESTful `reqparse.RequestParser()` constructor as source families.
- Same-file flow through straight-line assignments, bounded `if/else` joins, and statically resolved direct calls to unique, undecorated synchronous module-level functions (argument-to-parameter propagation only; maximum three call edges).
- SQL execution candidates through `.execute()` / `.executemany()`, process execution candidates through
  qualified `subprocess` / `os` calls, and direct `eval()` / `exec()` calls.
- Source and sink line/column evidence, source expression, intermediate variable
  names, and source digest.

## Explicit non-claims

- Direct-call return summaries are limited to parameter aliases and input/request sources returned directly or through modeled same-scope assignments/if branches. No composed return summaries across helper calls, method/receiver resolution, dynamic dispatch, decorated-function resolution, async-call execution, or cross-module propagation. Recursive calls, ambiguous names, unresolved star/keyword bindings, and unsupported nested return expressions are bounded or diagnosed rather than inferred. The Flask-RESTful source recognition does not by itself establish a path through Postgraas-style method calls.
- No cross-file/import/type resolution.
- `if/else` branches are analyzed with branch-local environments and conservative may-taint joins; an absent `else` includes the unchanged fall-through path. Branches terminated by `return` or `raise` are excluded from the post-branch join. This can intentionally retain a candidate when any reachable modeled branch carries tainted provenance.
- Loops, exception handlers, match statements, and context managers remain unsupported and produce `control_flow_not_analyzed` diagnostics rather than being flattened.
- No destructuring assignment analysis; it produces a
  `destructuring_assignment_not_analyzed` diagnostic. Annotation-only assignments
  preserve the existing binding.
- No sanitizer model; a candidate is not a proof that input remains unsafe.
- No runtime reachability, exploitability, or dynamic validation.
- No project code execution and no network access.

The result status `static_dataflow_candidate` means only that the AST expression
flow is supported by the narrow model. It is not a confirmed vulnerability.
The feature remains separate from `mizan scan` until a later measured
integration step is approved.
