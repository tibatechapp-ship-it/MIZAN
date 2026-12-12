"""Evidence-first inventory of Python project boundaries and architecture surfaces.

The inventory records syntactic declarations only. It does not infer that an
endpoint is reachable, that authorization is effective, or that a database or
network operation executes.
"""
from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Mapping


_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
_AUTH_MARKERS = ("auth", "login", "permission", "require", "role", "protect", "policy")
_DB_METHODS = {"execute", "executemany", "query", "commit", "flush", "add", "delete", "bulk_save_objects"}
_HTTP_CLIENTS = {"requests", "httpx", "aiohttp", "urllib", "urllib.request"}
_HTTP_METHOD_CALLS = {"get", "post", "put", "patch", "delete", "request", "urlopen"}


@dataclass(frozen=True, slots=True)
class ProjectSurface:
    surface_id: str
    kind: str
    path: str
    line: int
    label: str
    attributes: tuple[tuple[str, str], ...]
    evidence: str


@dataclass(frozen=True, slots=True)
class ProjectIntelligenceResult:
    schema: str
    status: str
    source_digests: tuple[tuple[str, str], ...]
    surfaces: tuple[ProjectSurface, ...]
    diagnostics: tuple[dict, ...]
    execution_performed: bool = False
    runtime_reachability: str = "not_assessed"

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "status": self.status,
            "source_digests": [
                {"path": path, "sha256": digest}
                for path, digest in self.source_digests
            ],
            "surfaces": [asdict(item) for item in self.surfaces],
            "diagnostics": list(self.diagnostics),
            "execution_performed": self.execution_performed,
            "runtime_reachability": self.runtime_reachability,
        }


def _id(*parts: object) -> str:
    raw = json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "surface_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _literal(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float, bool)):
        return str(node.value)
    return None


def _decorator_details(node: ast.AST) -> tuple[str, ast.Call | None]:
    call = node if isinstance(node, ast.Call) else None
    target = call.func if call is not None else node
    return _dotted(target), call


def _add(surfaces, kind, path, line, label, attrs, evidence):
    normalized_attrs = tuple(sorted((str(k), str(v)) for k, v in attrs.items()))
    surface_id = _id(kind, path, line, label, normalized_attrs, evidence)
    surfaces[surface_id] = ProjectSurface(
        surface_id, kind, path, line, label, normalized_attrs, evidence
    )


def analyze_project_surface_inventory(
    sources: Mapping[str, str],
) -> ProjectIntelligenceResult:
    """Inventory route, declared auth, DB, network, and input boundary surfaces."""
    if not isinstance(sources, Mapping):
        raise TypeError("sources must be a mapping of relative paths to text")
    normalized = {}
    diagnostics = []
    for path, source in sources.items():
        if (
            not isinstance(path, str) or not path or path.startswith("/")
            or "\\" in path or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            raise ValueError(f"unsafe or non-canonical source path: {path!r}")
        if not isinstance(source, str):
            raise TypeError(f"source text for {path!r} must be str")
        if path in normalized:
            raise ValueError(f"duplicate source path: {path}")
        normalized[path] = source

    surfaces = {}
    for path, source in sorted(normalized.items()):
        if not path.endswith((".py", ".pyi")):
            diagnostics.append({
                "code": "unsupported_language_not_indexed",
                "path": path,
                "message": "Project boundary inventory currently parses Python only.",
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
                decorator_records = [
                    (decorator, *_decorator_details(decorator))
                    for decorator in node.decorator_list
                ]
                declared_auth = [
                    (decorator, name)
                    for decorator, name, _call in decorator_records
                    if any(
                        marker in name.rsplit(".", 1)[-1].lower()
                        for marker in _AUTH_MARKERS
                    )
                ]
                for decorator, name, call in decorator_records:
                    leaf = name.rsplit(".", 1)[-1].lower()
                    route_method = leaf in _HTTP_METHODS or leaf in {"route", "api_route"}
                    if not route_method:
                        continue
                    route_path = _literal(call.args[0]) if call and call.args else None
                    methods = leaf.upper() if leaf in _HTTP_METHODS else "UNSPECIFIED"
                    if call is not None and leaf in {"route", "api_route"}:
                        for keyword in call.keywords:
                            if keyword.arg == "methods" and isinstance(keyword.value, (ast.List, ast.Tuple)):
                                methods = ",".join(
                                    str(item.value).upper() for item in keyword.value.elts
                                    if isinstance(item, ast.Constant) and isinstance(item.value, str)
                                ) or "DYNAMIC_OR_EMPTY"
                    if route_path is None:
                        diagnostics.append({
                            "code": "dynamic_route_path",
                            "path": path,
                            "line": int(decorator.lineno),
                            "message": "Route path is not a string literal; endpoint identity remains unresolved.",
                        })
                    _add(
                        surfaces, "api_endpoint", path, int(decorator.lineno),
                        f"{node.name} {route_path or '<dynamic>'}",
                        {
                            "handler": node.name,
                            "handler_line": int(node.lineno),
                            "route": route_path or "dynamic",
                            "methods": methods,
                            "authorization_declaration": (
                                "decorator_declared" if declared_auth else "not_detected"
                            ),
                        },
                        ast.get_source_segment(source, decorator) or name,
                    )
                for decorator, auth_name in sorted(
                    declared_auth,
                    key=lambda item: (item[1], int(item[0].lineno)),
                ):
                    _add(
                        surfaces, "authorization_declaration", path,
                        int(decorator.lineno),
                        f"{node.name}:{auth_name}",
                        {
                            "handler": node.name,
                            "handler_line": int(node.lineno),
                            "declaration": auth_name,
                        },
                        "@" + (ast.get_source_segment(source, decorator) or auth_name),
                    )

            if isinstance(node, ast.Call):
                dotted = _dotted(node.func)
                leaf = dotted.rsplit(".", 1)[-1].lower()
                root = dotted.split(".", 1)[0].lower()
                line = int(getattr(node, "lineno", 1))
                call_text = ast.get_source_segment(source, node) or dotted
                if leaf in _DB_METHODS and root in {"db", "database", "session", "cursor", "connection"}:
                    _add(
                        surfaces, "database_operation", path, line, dotted,
                        {"operation": leaf, "receiver": root}, call_text,
                    )
                if (
                    root in _HTTP_CLIENTS and leaf in _HTTP_METHOD_CALLS
                ) or dotted in {"urllib.request.urlopen", "urlopen"}:
                    _add(
                        surfaces, "network_boundary", path, line, dotted,
                        {"client": root, "operation": leaf}, call_text,
                    )
                if (
                    isinstance(node.func, ast.Name) and node.func.id == "input"
                ) or (
                    dotted == "sys.argv"
                ):
                    _add(
                        surfaces, "input_boundary", path, line, dotted,
                        {"source_family": "local_process_input"}, call_text,
                    )
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"execute", "executemany"}
                ):
                    receiver = _dotted(node.func.value).lower()
                    if any(token in receiver for token in ("cursor", "session", "connection", "db")):
                        _add(
                            surfaces, "database_operation", path, line, dotted,
                            {"operation": leaf, "receiver": receiver},
                            call_text,
                        )

            if isinstance(node, ast.Attribute) and _dotted(node) == "sys.argv":
                _add(
                    surfaces, "input_boundary", path, int(getattr(node, "lineno", 1)),
                    "sys.argv", {"source_family": "local_process_input"},
                    "sys.argv",
                )
            if isinstance(node, ast.Attribute) and node.attr in {
                "args", "form", "json", "data", "headers", "cookies", "GET", "POST", "files", "query_params"
            }:
                chain = _dotted(node)
                if chain.startswith("request.") or chain.startswith("req."):
                    _add(
                        surfaces, "input_boundary", path, int(getattr(node, "lineno", 1)),
                        chain, {"source_family": "http_request_data"}, chain,
                    )

    digests = tuple(
        (path, hashlib.sha256(source.encode("utf-8")).hexdigest())
        for path, source in sorted(normalized.items())
    )
    ordered = tuple(sorted(surfaces.values(), key=lambda item: (
        item.path, item.line, item.kind, item.surface_id
    )))
    return ProjectIntelligenceResult(
        schema="mizan.project-surface-inventory.v1",
        status="partial" if diagnostics else "complete",
        source_digests=digests,
        surfaces=ordered,
        diagnostics=tuple(sorted(diagnostics, key=lambda item: (
            item.get("path", ""), item.get("line") or 0, item["code"]
        ))),
    )
