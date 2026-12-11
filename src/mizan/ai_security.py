"""Static AI/LLM and MCP boundary checks for Python source text.

This scanner reports syntactic candidates only. It does not inspect prompts at
runtime, contact model providers, execute tools, or infer exploitability.
"""
from __future__ import annotations

import ast
import hashlib
from dataclasses import asdict, dataclass
from typing import Mapping

from .taint import is_input_source, is_request_source


_AI_CALL_MARKERS = (
    "chat.completions.create",
    "responses.create",
    "messages.create",
    "generate_content",
    "ollama.chat",
    "ollama.generate",
)
_MCP_CALL_NAMES = {"call_tool", "invoke_tool", "execute_tool"}
_CONTROL = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With,
            ast.AsyncWith, ast.Match)


@dataclass(frozen=True, slots=True)
class AISecurityFinding:
    finding_id: str
    kind: str
    severity: str
    path: str
    start_line: int
    start_column: int
    end_line: int
    end_column: int
    statement: str
    related_line: int | None
    evidence_limit: str = "static_candidate_not_runtime_verified"


@dataclass(frozen=True, slots=True)
class AISecurityResult:
    schema: str
    status: str
    findings: tuple[AISecurityFinding, ...]
    diagnostics: tuple[dict, ...]
    files_analyzed: int
    execution_performed: bool = False
    runtime_reachability: str = "not_assessed"

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "status": self.status,
            "findings": [asdict(item) for item in self.findings],
            "diagnostics": list(self.diagnostics),
            "files_analyzed": self.files_analyzed,
            "execution_performed": self.execution_performed,
            "runtime_reachability": self.runtime_reachability,
        }


def _qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _qualified_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _calls(node: ast.AST):
    class Collector(ast.NodeVisitor):
        def __init__(self):
            self.items = []

        def visit_Call(self, item):
            self.items.append(item)
            self.generic_visit(item)

        def visit_Lambda(self, item):
            return

        def visit_FunctionDef(self, item):
            return

        def visit_AsyncFunctionDef(self, item):
            return

        def visit_ClassDef(self, item):
            return
    collector = Collector()
    collector.visit(node)
    return collector.items


def _contains_untrusted(node: ast.AST) -> bool:
    return any(
        is_input_source(item) or is_request_source(item)
        for item in ast.walk(node)
    )


def _names(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def _model_call(call: ast.Call) -> bool:
    name = _qualified_name(call.func).lower()
    if any(marker in name for marker in _AI_CALL_MARKERS):
        return True
    tail = name.rsplit(".", 1)[-1]
    return tail in {"invoke", "ainvoke", "stream"} and any(
        token in name for token in ("llm", "model", "agent", "chat")
    )


def _mcp_call(call: ast.Call) -> bool:
    return _qualified_name(call.func).rsplit(".", 1)[-1].lower() in _MCP_CALL_NAMES


def _sink(call: ast.Call):
    name = _qualified_name(call.func).lower()
    if name in {"eval", "exec", "builtins.eval", "builtins.exec"} and call.args:
        return "dynamic_execution", call.args[0]
    if name in {"os.system", "os.popen", "subprocess.run", "subprocess.call",
                "subprocess.popen", "subprocess.check_call", "subprocess.check_output"} and call.args:
        return "process_execution", call.args[0]
    if name.endswith((".execute", ".executemany")) and call.args:
        return "sql_execution", call.args[0]
    if name.endswith(".write_text") and call.args:
        return "file_write", call.args[0]
    if name == "open" and len(call.args) >= 2:
        mode = call.args[1]
        if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and any(
            flag in mode.value for flag in ("w", "a", "x")
        ):
            return "file_write", call.args[0]
    return None


def _scope_bodies(tree: ast.Module):
    yield "<module>", tree.body
    class ScopeCollector(ast.NodeVisitor):
        def __init__(self):
            self.items = []

        def visit_FunctionDef(self, node):
            self.items.append((node.name, node.body))
            for statement in node.body:
                self.visit(statement)

        def visit_AsyncFunctionDef(self, node):
            self.items.append((node.name, node.body))
            for statement in node.body:
                self.visit(statement)

        def visit_ClassDef(self, node):
            for statement in node.body:
                self.visit(statement)

        def visit_Lambda(self, node):
            return
    collector = ScopeCollector()
    for statement in tree.body:
        collector.visit(statement)
    yield from collector.items


def _finding(path: str, kind: str, severity: str, node: ast.AST,
             source: str, related_line: int | None) -> AISecurityFinding:
    start = int(getattr(node, "lineno", 1))
    end = int(getattr(node, "end_lineno", start))
    col = int(getattr(node, "col_offset", 0))
    end_col = int(getattr(node, "end_col_offset", col))
    statement = ast.get_source_segment(source, node) or ast.dump(node, include_attributes=False)
    raw = f"{path}|{kind}|{start}|{col}|{end}|{end_col}|{statement}"
    fid = "ai_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
    return AISecurityFinding(
        fid, kind, severity, path, start, col, end, end_col,
        statement, related_line,
    )


def analyze_ai_security(sources: Mapping[str, str]) -> AISecurityResult:
    """Find explicit untrusted-prompt and model/tool-output sink candidates."""
    if not isinstance(sources, Mapping):
        raise TypeError("sources must map relative paths to source text")
    findings = {}
    diagnostics = []
    analyzed = 0
    for path, source in sorted(sources.items()):
        if (
            not isinstance(path, str) or not path or path.startswith("/")
            or "\\" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            raise ValueError(f"unsafe source path: {path!r}")
        if not isinstance(source, str):
            raise TypeError(f"source text for {path!r} must be str")
        if not path.endswith((".py", ".pyi")):
            diagnostics.append({
                "code": "unsupported_language",
                "path": path,
                "message": "AI security v1 analyzes Python source only.",
            })
            continue
        try:
            tree = ast.parse(source, filename=path, type_comments=True)
        except SyntaxError as exc:
            diagnostics.append({
                "code": "python_syntax_error",
                "path": path,
                "line": exc.lineno,
                "message": exc.msg,
            })
            continue
        analyzed += 1
        for scope, body in _scope_bodies(tree):
            model_values: dict[str, int] = {}
            tool_values: dict[str, int] = {}
            untrusted_values: dict[str, int] = {}
            for statement in body:
                if isinstance(statement, _CONTROL):
                    diagnostics.append({
                        "code": "control_flow_not_analyzed",
                        "path": path,
                        "scope": scope,
                        "line": statement.lineno,
                        "message": "AI output aliases are cleared at control-flow boundaries.",
                    })
                    model_values.clear()
                    tool_values.clear()
                    untrusted_values.clear()
                    continue
                calls = _calls(statement)
                statement_findings = []
                model_calls = [call for call in calls if _model_call(call)]
                tool_calls = [call for call in calls if _mcp_call(call)]
                for call in model_calls:
                    if any(
                        _contains_untrusted(arg)
                        or _names(arg).intersection(untrusted_values)
                        for arg in (*call.args, *(kw.value for kw in call.keywords))
                    ):
                        statement_findings.append(_finding(
                            path, "untrusted_input_to_model", "info",
                            call, source, None,
                        ))
                for call in calls:
                    sink = _sink(call)
                    if sink is None:
                        continue
                    sink_kind, argument = sink
                    referenced = _names(argument)
                    direct_model = any(
                        model_call is call or model_call in ast.walk(argument)
                        for model_call in model_calls
                    )
                    direct_tool = any(
                        tool_call is call or tool_call in ast.walk(argument)
                        for tool_call in tool_calls
                    )
                    if direct_model or referenced.intersection(model_values):
                        statement_findings.append(_finding(
                            path, f"model_output_to_{sink_kind}", "high",
                            call, source, next(iter(model_values.values()), None),
                        ))
                    if direct_tool or referenced.intersection(tool_values):
                        statement_findings.append(_finding(
                            path, f"tool_output_to_{sink_kind}", "high",
                            call, source, next(iter(tool_values.values()), None),
                        ))
                for call in tool_calls:
                    if not any(item.kind.startswith("tool_output") for item in statement_findings):
                        # Inventory the tool invocation itself without labeling it a vulnerability.
                        pass
                for item in statement_findings:
                    findings[item.finding_id] = item

                assigned_names = set()
                assigned_value = None
                is_augmented_assignment = isinstance(statement, ast.AugAssign)
                if isinstance(statement, ast.Assign):
                    assigned_value = statement.value
                    for target in statement.targets:
                        assigned_names.update(
                            name.id for name in ast.walk(target) if isinstance(name, ast.Name)
                        )
                elif isinstance(statement, ast.AnnAssign):
                    assigned_value = statement.value
                    assigned_names.update(
                        name.id for name in ast.walk(statement.target) if isinstance(name, ast.Name)
                    )
                elif isinstance(statement, ast.NamedExpr):
                    assigned_value = statement.value
                    if isinstance(statement.target, ast.Name):
                        assigned_names.add(statement.target.id)
                elif is_augmented_assignment:
                    assigned_value = statement.value
                    if isinstance(statement.target, ast.Name):
                        assigned_names.add(statement.target.id)
                    else:
                        diagnostics.append({
                            "code": "augmented_assignment_target_not_analyzed",
                            "path": path,
                            "scope": scope,
                            "line": int(statement.lineno),
                            "message": "Only simple-name augmented assignments preserve AI taint aliases.",
                        })
                prior_model_values = {
                    name: model_values[name] for name in assigned_names
                    if name in model_values
                }
                prior_tool_values = {
                    name: tool_values[name] for name in assigned_names
                    if name in tool_values
                }
                prior_untrusted_values = {
                    name: untrusted_values[name] for name in assigned_names
                    if name in untrusted_values
                }
                for name in assigned_names:
                    model_values.pop(name, None)
                    tool_values.pop(name, None)
                    untrusted_values.pop(name, None)
                if assigned_value is not None:
                    if _contains_untrusted(assigned_value) or _names(assigned_value).intersection(untrusted_values):
                        source_lines = [
                            int(node.lineno) for node in ast.walk(assigned_value)
                            if hasattr(node, "lineno")
                            and (is_input_source(node) or is_request_source(node))
                        ]
                        inherited_lines = [
                            untrusted_values[name]
                            for name in _names(assigned_value)
                            if name in untrusted_values
                        ]
                        origin_line = min(source_lines + inherited_lines) if source_lines or inherited_lines else int(statement.lineno)
                        for name in assigned_names:
                            untrusted_values[name] = origin_line
                    if any(_model_call(call) for call in _calls(assigned_value)):
                        for name in assigned_names:
                            model_values[name] = int(statement.lineno)
                    if any(_mcp_call(call) for call in _calls(assigned_value)):
                        for name in assigned_names:
                            tool_values[name] = int(statement.lineno)
                    if isinstance(assigned_value, ast.Name):
                        if assigned_value.id in untrusted_values:
                            for name in assigned_names:
                                untrusted_values[name] = untrusted_values[assigned_value.id]
                        if assigned_value.id in model_values:
                            for name in assigned_names:
                                model_values[name] = model_values[assigned_value.id]
                        if assigned_value.id in tool_values:
                            for name in assigned_names:
                                tool_values[name] = tool_values[assigned_value.id]
                if is_augmented_assignment:
                    for name, line in prior_untrusted_values.items():
                        untrusted_values[name] = min(
                            line, untrusted_values.get(name, line)
                        )
                    for name, line in prior_model_values.items():
                        model_values[name] = min(line, model_values.get(name, line))
                    for name, line in prior_tool_values.items():
                        tool_values[name] = min(line, tool_values.get(name, line))

    ordered = tuple(sorted(findings.values(), key=lambda x: (
        x.path, x.start_line, x.start_column, x.kind, x.finding_id
    )))
    return AISecurityResult(
        schema="mizan.ai-security.v1",
        status="partial" if diagnostics else "complete",
        findings=ordered,
        diagnostics=tuple(sorted(diagnostics, key=lambda x: (
            x.get("path", ""), x.get("line") or 0, x["code"]
        ))),
        files_analyzed=analyzed,
    )
