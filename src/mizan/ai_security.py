"""Evidence-first AI/LLM and MCP security boundary analysis.

The analyzer recognizes a deliberately narrow set of model-call APIs and
straight-line data propagation within one lexical scope. Results are static
candidates, never proof of execution, prompt injection, exploitability, or
authorization failure.
"""
from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Mapping


_MODEL_METHODS = {"invoke", "ainvoke", "generate", "agenerate", "predict", "complete", "generate_content"}
_MODEL_SUFFIXES = (
    "chat.completions.create", "responses.create", "messages.create",
    "chat.completions.parse", "generate_content",
)
_MODEL_ROOTS = {"llm", "model", "ollama", "openai", "anthropic", "genai", "litellm", "bedrock", "vertexai"}
_PROCESS_METHODS = {"run", "call", "popen", "check_call", "check_output"}
_TOOL_METHODS = {"call_tool", "invoke_tool", "execute_tool"}
_MCP_DECORATOR_NAMES = {"tool", "mcp.tool", "server.tool", "app.tool"}


@dataclass(frozen=True, slots=True)
class AISecurityEvidence:
    path: str
    line: int
    column: int
    expression: str


@dataclass(frozen=True, slots=True)
class AISecurityCandidate:
    candidate_id: str
    kind: str
    scope: str
    source: AISecurityEvidence
    sink: AISecurityEvidence
    status: str = "static_ai_boundary_candidate"
    runtime_reachability: str = "not_assessed"
    exploitability: str = "not_assessed"


@dataclass(frozen=True, slots=True)
class MCPToolDeclaration:
    tool_id: str
    path: str
    line: int
    function: str
    decorator: str
    parameters: tuple[str, ...]
    evidence: str


@dataclass(frozen=True, slots=True)
class AISecurityResult:
    schema: str
    status: str
    candidates: tuple[AISecurityCandidate, ...]
    tools: tuple[MCPToolDeclaration, ...]
    diagnostics: tuple[dict, ...]
    execution_performed: bool = False
    runtime_reachability: str = "not_assessed"

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "status": self.status,
            "candidates": [
                {
                    **asdict(item),
                    "source": asdict(item.source),
                    "sink": asdict(item.sink),
                }
                for item in self.candidates
            ],
            "mcp_tools": [asdict(item) for item in self.tools],
            "diagnostics": list(self.diagnostics),
            "execution_performed": self.execution_performed,
            "runtime_reachability": self.runtime_reachability,
        }


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _span(node: ast.AST) -> tuple[int, int] | None:
    line = getattr(node, "lineno", None)
    if line is None:
        return None
    return int(line), int(getattr(node, "col_offset", 0))


def _evidence(path: str, node: ast.AST, source: str) -> AISecurityEvidence:
    line, column = _span(node) or (1, 0)
    return AISecurityEvidence(
        path, line, column,
        ast.get_source_segment(source, node) or ast.dump(node, include_attributes=False),
    )


def _model_call(call: ast.Call) -> bool:
    name = _dotted(call.func).lower()
    parts = name.split(".")
    if name.endswith(_MODEL_SUFFIXES):
        return parts[0] in (_MODEL_ROOTS | {"client", "azure", "vertexai"})
    return bool(parts and parts[-1] in _MODEL_METHODS and parts[0] in _MODEL_ROOTS)


def _model_origins(node: ast.AST | None, env: dict[str, tuple[AISecurityEvidence, ...]], path: str, source: str):
    if node is None:
        return ()
    if isinstance(node, ast.Call) and _model_call(node):
        return (_evidence(path, node, source),)
    if isinstance(node, ast.Name):
        return env.get(node.id, ())
    found = []
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        found.extend(_model_origins(child, env, path, source))
    unique = {}
    for item in found:
        unique[(item.path, item.line, item.column, item.expression)] = item
    return tuple(unique.values())


def _user_input(node: ast.AST | None) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "input":
        return True
    if isinstance(node, ast.Attribute) and node.attr in {
        "args", "form", "json", "data", "headers", "cookies", "GET", "POST", "files", "query_params"
    }:
        chain = _dotted(node)
        if chain.startswith(("request.", "req.")):
            return True
    return any(_user_input(child) for child in ast.iter_child_nodes(node))


def _sink(call: ast.Call) -> tuple[str, ast.AST] | None:
    func = call.func
    dotted = _dotted(func).lower()
    parts = dotted.split(".")
    leaf = parts[-1] if parts else ""
    root = parts[0] if parts else ""
    if isinstance(func, ast.Name) and func.id in {"eval", "exec"} and call.args:
        return "model_output_to_dynamic_execution", call.args[0]
    if leaf in _PROCESS_METHODS and root == "subprocess" and call.args:
        return "model_output_to_process_execution", call.args[0]
    if leaf in {"system", "popen"} and root == "os" and call.args:
        return "model_output_to_process_execution", call.args[0]
    if leaf in {"execute", "executemany"} and call.args and isinstance(func, ast.Attribute):
        receiver = _dotted(func.value).lower()
        receiver_parts = set(receiver.split("."))
        if receiver_parts.intersection({
            "cursor", "session", "connection", "db", "database", "engine"
        }):
            return "model_output_to_sql_execution", call.args[0]
    if leaf == "write_text" and call.args:
        receiver = func.value if isinstance(func, ast.Attribute) else None
        if isinstance(receiver, ast.Call) and _dotted(receiver.func).lower() in {"path", "purepath"}:
            return "model_output_to_file_write", call.args[0]
    if leaf == "write" and call.args and isinstance(func, ast.Attribute):
        receiver = func.value
        receiver_name = _dotted(receiver).lower()
        if receiver_name.rsplit(".", 1)[-1] in {"file", "stream", "handle", "fp"}:
            return "model_output_to_file_write", call.args[0]
        if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name) and receiver.func.id == "open":
            return "model_output_to_file_write", call.args[0]
    if leaf in _TOOL_METHODS and call.args:
        return "model_output_to_tool_input", call.args[0]
    return None


def _assigned_names(node: ast.AST) -> tuple[str, ...]:
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, (ast.Tuple, ast.List)):
        return tuple(name for item in node.elts for name in _assigned_names(item))
    return ()


def _scope_candidates(
    body: list[ast.stmt], *, path: str, source: str, scope: str,
    diagnostics: list[dict], candidates: dict[str, AISecurityCandidate],
):
    model_env: dict[str, tuple[AISecurityEvidence, ...]] = {}
    user_env: set[str] = set()
    unsupported = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With,
                   ast.AsyncWith, ast.Match)
    for statement in body:
        if isinstance(statement, unsupported):
            diagnostics.append({
                "code": "ai_flow_control_flow_not_analyzed",
                "path": path,
                "line": int(getattr(statement, "lineno", 1)),
                "scope": scope,
                "message": "AI dataflow state is cleared at unsupported control-flow joins.",
            })
            model_env.clear()
            user_env.clear()
            continue
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue

        expressions = []
        targets = ()
        if isinstance(statement, ast.Assign):
            expressions = [statement.value]
            targets = tuple(name for target in statement.targets for name in _assigned_names(target))
        elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
            if statement.value is not None:
                expressions = [statement.value]
            targets = _assigned_names(statement.target)
        elif isinstance(statement, ast.Expr):
            expressions = [statement.value]
        elif isinstance(statement, ast.Return):
            if statement.value is not None:
                expressions = [statement.value]
        elif isinstance(statement, ast.Raise):
            if statement.exc is not None:
                expressions = [statement.exc]
            if statement.cause is not None:
                expressions.append(statement.cause)

        for expression in expressions:
            for call in ast.walk(expression):
                if not isinstance(call, ast.Call):
                    continue
                if _model_call(call):
                    prompt_args = list(call.args) + [item.value for item in call.keywords]
                    if any(_user_input(arg) or any(
                        isinstance(child, ast.Name) and child.id in user_env
                        for child in ast.walk(arg)
                    ) for arg in prompt_args):
                        origin = next((
                            _evidence(path, child, source)
                            for arg in prompt_args for child in ast.walk(arg)
                            if isinstance(child, ast.Name) and child.id in user_env
                        ), _evidence(path, prompt_args[0], source) if prompt_args else _evidence(path, call, source))
                        sink = _evidence(path, call, source)
                        candidate_id = _id("ai_", path, scope, "untrusted_input_to_model_prompt", origin, sink)
                        candidates[candidate_id] = AISecurityCandidate(
                            candidate_id, "untrusted_input_to_model_prompt", scope, origin, sink
                        )
                sink_info = _sink(call)
                if sink_info is not None:
                    kind, argument = sink_info
                    origins = _model_origins(argument, model_env, path, source)
                    for origin in origins:
                        sink_evidence = _evidence(path, call, source)
                        candidate_id = _id("ai_", path, scope, kind, origin, sink_evidence)
                        candidates[candidate_id] = AISecurityCandidate(
                            candidate_id, kind, scope, origin, sink_evidence
                        )

        if targets:
            value = expressions[0] if expressions else None
            origins = _model_origins(value, model_env, path, source)
            for name in targets:
                if origins:
                    model_env[name] = origins
                else:
                    model_env.pop(name, None)
                has_user_input = _user_input(value) or (
                    value is not None and any(
                        isinstance(child, ast.Name) and child.id in user_env
                        for child in ast.walk(value)
                    )
                )
                if has_user_input:
                    user_env.add(name)
                else:
                    user_env.discard(name)


def _id(prefix: str, *parts: object) -> str:
    def stable(value):
        if isinstance(value, AISecurityEvidence):
            return (value.path, value.line, value.column, value.expression)
        return value
    raw = json.dumps([stable(item) for item in parts], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return prefix + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def analyze_ai_security(sources: Mapping[str, str]) -> AISecurityResult:
    """Find narrow model-output sinks, untrusted prompt inputs, and MCP tools."""
    if not isinstance(sources, Mapping):
        raise TypeError("sources must be a mapping of relative paths to text")
    normalized = {}
    for path, source in sources.items():
        if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path:
            raise ValueError("source paths must be relative POSIX paths")
        if any(part in {"", ".", ".."} for part in path.split("/")):
            raise ValueError(f"unsafe source path: {path!r}")
        if not isinstance(source, str):
            raise TypeError(f"source text for {path!r} must be str")
        if path in normalized:
            raise ValueError(f"duplicate source path: {path}")
        normalized[path] = source

    diagnostics = []
    candidates = {}
    tools = {}
    for path, source in sorted(normalized.items()):
        if not path.endswith((".py", ".pyi")):
            diagnostics.append({
                "code": "ai_security_unsupported_language",
                "path": path,
                "message": "AI security inventory currently parses Python only.",
            })
            continue
        try:
            tree = ast.parse(source, filename=path, type_comments=True)
        except SyntaxError as exc:
            diagnostics.append({
                "code": "python_syntax_error",
                "path": path,
                "line": int(exc.lineno or 1),
                "message": exc.msg,
            })
            continue

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    target = decorator.func if isinstance(decorator, ast.Call) else decorator
                    name = _dotted(target).lower()
                    if name in _MCP_DECORATOR_NAMES or name.endswith(".tool"):
                        params = tuple(
                            arg.arg for arg in (
                                list(node.args.posonlyargs) + list(node.args.args)
                                + list(node.args.kwonlyargs)
                            )
                        )
                        line = int(decorator.lineno)
                        evidence = ast.get_source_segment(source, decorator) or name
                        tool_id = _id("mcp_", path, line, node.name, name, params)
                        tools[tool_id] = MCPToolDeclaration(
                            tool_id, path, line, node.name, name, params, evidence
                        )

        _scope_candidates(
            tree.body, path=path, source=source, scope="module",
            diagnostics=diagnostics, candidates=candidates,
        )
        functions = []
        class Collector(ast.NodeVisitor):
            def visit_FunctionDef(self, node):
                functions.append(node)
                self.generic_visit(node)
            def visit_AsyncFunctionDef(self, node):
                functions.append(node)
                self.generic_visit(node)
        Collector().visit(tree)
        for function in functions:
            _scope_candidates(
                function.body, path=path, source=source,
                scope=f"{function.name}@{function.lineno}",
                diagnostics=diagnostics, candidates=candidates,
            )

    ordered_candidates = tuple(sorted(candidates.values(), key=lambda item: item.candidate_id))
    ordered_tools = tuple(sorted(tools.values(), key=lambda item: item.tool_id))
    return AISecurityResult(
        schema="mizan.ai-security.v1",
        status="partial" if diagnostics else "complete",
        candidates=ordered_candidates,
        tools=ordered_tools,
        diagnostics=tuple(sorted(diagnostics, key=lambda item: (
            item.get("path") or "", item.get("line") or 0, item.get("code") or ""
        ))),
    )
