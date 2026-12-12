# MIZAN Intelligence Core — D2 Interprocedural Dataflow v1

## Scope

D2 adds static argument-to-parameter, parameter-to-return, and return-to-callsite transfer records for uniquely resolved local Python calls. It composes exact nested-call boundaries into bounded multi-hop paths when AST source positions match. It reuses MIZAN's repository resolver and symbol inventory; it does not add a second import resolver.

## Evidence contract

- Actual argument and formal parameter locations are recorded separately.
- Return expression and callsite locations are recorded separately.
- Transfer edges are emitted only for a uniquely resolved local function target.
- Starred and variadic arguments, keyword unpacking, unresolved calls, ambiguous bindings, and unsupported targets remain diagnostics or omitted transfers.
- Every transfer and composed path is static and marked `not_runtime_verified`.
- Multi-hop composition keys formal parameters by declaration location, not by parameter name alone.
- Composition is bounded by `max_hops` (default 12 transfers) and `max_paths` (default 1,000 paths); depth, path-count, and recursive-call boundaries produce diagnostics.
- Nested-call composition requires exact full AST-span matches between a returned call expression and the enclosing call's actual argument. Variable aliases, assignment propagation, branch joins, and expression semantics are not inferred.

## Explicit limits

No runtime taint propagation is claimed. Dynamic dispatch, decorators that replace callables, reflection, monkey-patching, variadic argument expansion, assignment aliases, exception/control-flow path feasibility, and runtime reachability are not assessed. A composed path means only that the recorded static transfer boundaries join under the documented syntactic constraints; it is not proof that execution occurs or that data reaches a security-sensitive sink. Recursive calls are not expanded.

## Validation

Run the dedicated `tests/test_interprocedural_dataflow.py` tests and the complete project CI matrix on the final PR head. D2 remains a Draft PR pending independent review and a benchmark corpus.
