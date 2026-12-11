# MIZAN Intelligence Core — D2 Interprocedural Dataflow v1

## Scope

D2 adds static argument-to-parameter and return-to-callsite transfer records for uniquely resolved local Python calls. It reuses MIZAN's repository resolver and symbol inventory; it does not add a second import resolver.

## Evidence contract

- Actual argument and formal parameter locations are recorded separately.
- Return expression and callsite locations are recorded separately.
- Transfer edges are emitted only for a uniquely resolved local function target.
- Starred and variadic arguments, keyword unpacking, unresolved calls, ambiguous bindings, and unsupported targets remain diagnostics or omitted transfers.
- Every transfer is static and marked `not_runtime_verified`.

## Explicit limits

No taint propagation across these edges is claimed yet. Dynamic dispatch, decorators that replace callables, reflection, monkey-patching, variadic argument expansion, exception/control-flow path feasibility, and runtime reachability are not assessed. A transfer edge means a syntactically resolved boundary mapping, not proof that execution occurs or that data reaches a security-sensitive sink.

## Validation

Run the dedicated `tests/test_interprocedural_dataflow.py` tests and the complete project CI matrix on the final PR head. D2 remains a Draft PR pending independent review and a benchmark corpus.
