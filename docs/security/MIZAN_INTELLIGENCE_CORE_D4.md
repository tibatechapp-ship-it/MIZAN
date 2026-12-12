# MIZAN Intelligence Core — D4 Attack Path Correlation v1

## Scope

D4 integrates existing same-file, same-lexical-scope Python source-to-sink candidates into the unified graph and correlates them with an API route only when the candidate's function scope matches the exact route-handler declaration line.

It also links a candidate to a database-operation inventory item when both identify the same source file and line.

## Evidence and interpretation

Each candidate retains separate source and sink evidence. Route correlation is labeled `same_handler_declaration`; database correlation is labeled `same_source_line`. Neither label proves that the route is registered, reachable, or that the sink executes.

## Limits

No cross-function or cross-module taint propagation is claimed by D4. Control-flow feasibility, sanitization, dynamic dispatch, middleware, framework routing, runtime reachability, and exploitability remain unassessed. Unsupported control flow remains diagnostic and must not be flattened into a fabricated path.
