# A1 — Python call graph and inheritance slice

This increment adds a conservative, single-file relationship layer over the
Python Symbols/Scopes prototype.

## Implemented

- Bare-name calls are linked only when the existing lexical resolver points to
  a same-file function or class symbol.
- Builtin calls are classified separately and do not become project call edges.
- Attribute dispatch, dynamic callable expressions, and unresolved names remain
  unresolved; receiver type inference and virtual dispatch are not attempted.
- Class inheritance is linked only when a bare base name resolves to a class
  symbol in the same file.
- External, qualified, dynamic, and non-class bases retain explicit unresolved
  or resolved-non-class states.
- If a function/class/import binding is also assigned another value in the
  same lexical scope, references are marked `ambiguous-rebound`; call and
  inheritance edges to the earlier declaration are suppressed.
- Call and inheritance records carry source spans and stable per-result IDs.
Lambda-body calls remain caller-unattributed because this slice does not yet
create callable symbols for lambdas.

## Boundaries

- Python only; one source file per analysis result.
- No cross-file/import graph, type inference, descriptor resolution, MRO
  computation, dynamic dispatch, taint propagation, or production scanner
  integration.
- A direct lexical edge is a static relationship, not proof that the call is
  reachable at runtime or that a security sink is exploitable.
- Unresolved relationships are retained rather than guessed.

## Validation

Focused positive and negative tests cover direct calls, nested callers,
shadowed names, builtin calls, attribute-dispatch refusal, direct inheritance,
external/qualified bases, non-class bases, and syntax-error fail-closed behavior.
