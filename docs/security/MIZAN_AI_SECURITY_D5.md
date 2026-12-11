# D5 — AI Security Intelligence v1

Python-only static checks identify request/input data passed to known model API
families and model/MCP tool results passed to selected execution sinks
(eval/exec, process launch, SQL execution, and file writes). Straight-line
request/input-derived aliases and model/tool-result aliases are tracked within
one lexical scope, including simple-name augmented assignments; state is
cleared at control-flow boundaries to avoid pretending branch joins were
analyzed. Augmented assignments to attributes/subscripts remain diagnostic-only.

Findings are static candidates, not proof of prompt injection, tool compromise,
data exfiltration, or runtime execution. Provider names and method patterns
are heuristics; unsupported SDKs, wrappers, reflection, and languages remain
coverage gaps. No provider is contacted and no code is executed.
