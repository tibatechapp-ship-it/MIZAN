# MIZAN Intelligence Core — D2 extension: Interprocedural Taint v1

## Scope

This extension adds a bounded one-call-boundary taint pass:

1. Identify request-data and local-process input sources in the caller.
2. Propagate source evidence through simple assignments and augmented assignments in one lexical scope; augmented assignments retain taint from the prior target value as well as the right-hand expression.
3. Require MIZAN's repository resolver to identify a unique local callee.
4. Map a tainted actual argument to its declared formal parameter.
5. Propagate that parameter through simple straight-line assignments in the callee.
6. Emit a candidate when the tainted value reaches a selected execution, SQL, or file-write sink.

The candidate retains source, callsite, and sink evidence.

## Limits

This is one resolved call boundary only. Return-to-caller taint propagation, nested multi-hop calls, recursion, dynamic dispatch, decorators that replace functions, aliases beyond simple names, branch/loop/exception joins, sanitizers, and runtime path feasibility are not assessed. Unsupported control flow clears taint state and emits diagnostics.

A candidate is a static source-to-sink possibility, not proof of execution or exploitability.
