# LLM output-to-sink analysis — first Python slice

Date: 2026-12-03

## What this slice detects

MIZAN's Python AST pass recognizes a deliberately bounded set of model-response-producing calls and propagates the returned object through the existing same-file, plain-name fixpoint engine:

- OpenAI-style `*.chat.completions.create(...)`
- OpenAI Responses-style `*.responses.create(...)`
- Anthropic-style `*.messages.create(...)`
- Google Generative AI-style `*.generate_content(...)`
- Ollama-style `ollama.chat(...)` and `ollama.generate(...)`
- Named LangChain-style receivers `llm`, `chain`, `agent`, or `model` with `invoke`, `run`, `predict`, `generate`, or `complete`

The first sinks are process execution (subprocess launchers and `os.system`/`os.popen`) and SQL execution (`execute`, `executemany`, `executescript`). For subprocess launchers, the first argument is checked positionally or through the documented `args=` parameter; unrelated keywords such as `cwd=` and `env=` are not treated as command text. SQL execution checks the first positional argument or recognized query keywords (`operation`, `query`, `sql`, `statement`). A finding is emitted only when the recognized model-response value reaches the sink's command/query argument.

Rule: `llm-output-to-dangerous-sink` (high).

## Explicit non-claims and limitations

- Python AST only; no JavaScript, TypeScript, Go, Java, or PHP support.
- Single file only; no interprocedural or cross-module flow.
- Propagation uses plain variable names and the existing bounded fixpoint. Attribute/dictionary aliasing, closures, object identity, and precise function-scope separation are not modeled.
- The API recognizer is intentionally narrow. Unknown SDKs, wrappers, aliases, streaming APIs, tool-call objects, and custom model clients may be missed.
- No prompt-injection finding is emitted merely because user-controlled input is included in a prompt. That is common application behavior and is not, by itself, proof of a vulnerability.
- Existing structural rules for dynamic execution, unsafe deserialization, SQL interpolation, and shell execution remain separate and may report the same code site under their own rule IDs.
- A finding indicates a statically recognized source-to-sink path, not proof that the model output is attacker-controlled or that exploitation succeeds.

## Acceptance work still required

1. Build an independently labelled corpus spanning real SDK versions and wrapper idioms.
2. Measure precision and false negatives; do not infer quality from unit tests alone.
3. Add safe-wrapper/sanitizer modeling only with documented semantics and negative fixtures.
4. Extend sinks only when each sink has positive, negative, and real-project adjudication.
5. Add interprocedural and cross-file flow only as a separate measured wave.

This first slice adds no runtime dependency and performs no model invocation, network request, command execution, or filesystem modification during scanning.
