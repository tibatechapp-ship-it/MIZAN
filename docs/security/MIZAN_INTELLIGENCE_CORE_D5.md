# MIZAN Intelligence Core — D5 AI Security Intelligence v1

## Scope

D5 adds a narrow, evidence-first Python AI/LLM boundary analyzer:

- Recognized model output assigned to local names and passed to selected dynamic execution, process, recognized database receiver, Path-style file-write, or tool-execution sinks.
- Direct or simply assigned request input entering recognized model prompt calls.
- MCP-style tool decorator declarations with function and parameter inventory.
- Separate source/sink locations and explicit unsupported-control-flow diagnostics.

## Interpretation

These are static AI dataflow candidates, not proof of prompt injection, successful execution, data exfiltration, or exploitability. A request value entering a model prompt is a trust-boundary observation, not automatically a vulnerability. Model output reaching an execution or write sink is a candidate requiring contextual review.

## Limits

Recognized LLM APIs and sinks are intentionally allowlisted. Aliases, wrappers, framework-specific response objects, cross-function/module propagation, control-flow joins, sanitizers, tool authorization, MCP transport semantics, and runtime behavior are not fully modeled. Unsupported control flow clears propagation state and emits a diagnostic.

## Safety

The analyzer never invokes models, MCP tools, subprocesses, or project code. All output is read-only and marked `not_runtime_verified`.
