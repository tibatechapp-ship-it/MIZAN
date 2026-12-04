"""Object-level authorization boundary analysis — wave 7.5.

docs/ROADMAP.md item 7.5 (MIZAN-P1): AST/dataflow checks for
object-level authorization BEFORE any broad regex rules, behind the
same mandatory 0-FP gate as every other wave. Built on the 7-H
written decision: function isolation first, no module-scope name
collisions, no cross-module summaries.

The shape analyzed (OWASP API Security #1 — BOLA / IDOR family):

  a route handler fetches an object keyed by a client-controlled
  identifier (a route parameter or request.* data) with NO
  authorization signal anywhere in the handler.

Reported severity is MEDIUM and the rule id ends in ``-candidate`` on
purpose: static analysis cannot prove an authorization absence —
authorization applied by middleware, a dependency-injected policy
object, or a view-level wrapper outside the handler body is invisible
here. The finding asks for verification; it never asserts a breach.

Function isolation (the 7-H lesson, applied):

  * a handler's client-controlled identifiers are ITS parameters and
    the request.* taint of ITS own body — a name assigned in another
    function never carries taint into this one;
  * nested ``def``/``class`` subtrees inside a handler are skipped for
    both sink search and protection search — a helper function's
    internals are not the handler's.

Negative signals (each one silences the handler — a fixed frozenset,
no loose substring matching):

  * an authorization decorator from AUTHZ_DECORATORS;
  * the fetch itself is identity-scoped (references current_user /
    g.user / request.user in its arguments);
  * an ownership comparison (owner/owner_id/user_id/... attribute
    compared against an identity expression);
  * an explicit refusal: abort(4xx) or raising Forbidden /
    PermissionError / HTTPException(status_code>=400).

This module imports only ``taint`` (which imports nothing from the
analyzer) — no import cycle.
"""

import ast

from mizan import taint as _taint
from mizan.rule_catalog import UNAUTHORIZED_OBJECT_ACCESS_RULE_ID

RULE_ID = UNAUTHORIZED_OBJECT_ACCESS_RULE_ID

# Route decorators that mark a handler: Flask/Blueprint ``.route`` and
# FastAPI/APIRouter HTTP verbs. A bare ``.get`` with no positional
# argument is NOT a route (cannot be a path) — e.g. dict-like receivers.
ROUTE_VERBS = frozenset({
    "route", "get", "post", "put", "patch", "delete",
})

# Fixed set — no loose substring matching. Each name is a real,
# documented authorization decorator in a mainstream framework.
AUTHZ_DECORATORS = frozenset({
    "login_required", "auth_required", "authenticated",
    "jwt_required", "token_required", "permission_required",
    "roles_required", "role_required", "admin_required",
    "api_key_required", "requires_auth", "authorized",
    "has_permission", "has_role",
})

# Object attributes whose comparison against an identity expression is
# an ownership check.
OWNER_ATTRS = frozenset({
    "owner", "owner_id", "user_id", "author", "author_id",
    "created_by", "created_by_id", "account_id", "profile_id",
})

# Expression roots that carry the *requesting* identity.
IDENTITY_ROOTS = frozenset({"current_user", "g", "request"})
_IDENTITY_ATTRS = frozenset({
    "user", "current_user", "profile", "identity", "account",
})

# Refusal exits that prove an authorization decision exists.
REFUSAL_NAMES = frozenset({
    "Forbidden", "PermissionError", "NotAuthorizedException",
    "UnauthorizedException", "HTTPForbidden", "HTTPUnauthorized",
})

_MAX_CCID_PARAM_NAMES = 64


def _attr_chain(node):
    """(root_name, [attrs...]) for a Name/Attribute chain."""
    attrs = []
    while isinstance(node, ast.Attribute):
        attrs.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return node.id, list(reversed(attrs))
    return None, attrs


def is_identity_expr(node):
    """True for expressions carrying the requesting identity.

    Deliberately narrow: ``current_user`` (Flask-Login), ``g.user`` /
    ``g.current_user`` (Flask app-context), ``request.user`` /
    ``request.state.user`` (Django / FastAPI). A bare ``g`` without a
    user-ish attribute is NOT identity — ``g`` carries arbitrary state.
    """
    root, attrs = _attr_chain(node)
    if root == "current_user":
        return True
    if root == "g" and any(a in _IDENTITY_ATTRS for a in attrs):
        return True
    if root == "request" and any(a in _IDENTITY_ATTRS for a in attrs):
        return True
    return False


def _is_route_handler(func):
    """A FunctionDef decorated with a route/verb call taking a path."""
    for dec in func.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        if not isinstance(dec.func, ast.Attribute):
            continue
        if dec.func.attr not in ROUTE_VERBS:
            continue
        if not dec.args:
            continue
        return True
    return False


def _decorator_names(func):
    """Dotted names of every decorator, for the authz check."""
    names = []
    for dec in func.decorator_list:
        root, attrs = _attr_chain(dec)
        if root:
            names.append(".".join([root] + attrs))
        elif isinstance(dec, ast.Call):
            root2, attrs2 = _attr_chain(dec.func)
            if root2:
                names.append(".".join([root2] + attrs2))
    return names


def _handler_params(func):
    """Parameter names of the handler itself (client-controlled route
    data in every mainstream framework) — minus self/cls."""
    a = func.args
    names = []
    for group in (a.posonlyargs, a.args, a.kwonlyargs):
        for arg in group:
            names.append(arg.arg)
    if a.vararg:
        names.append(a.vararg.arg)
    if a.kwarg:
        names.append(a.kwarg.arg)
    return {n for n in names if n not in {"self", "cls"}}


def _subtree_without_nested_defs(func):
    """Yield every node of the handler's body, skipping nested
    def/class subtrees (function isolation — the 7-H decision)."""
    stack = []
    for stmt in func.body:
        stack.append(stmt)
    while stack:
        node = stack.pop()
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            continue
        yield node
        for child in ast.iter_child_nodes(node):
            stack.append(child)


def _client_controlled(func, nodes):
    """Names in THIS function a client controls: its parameters plus
    names tainted from request.* data inside its own body."""
    ccids = _handler_params(func)
    if len(ccids) > _MAX_CCID_PARAM_NAMES:
        return set()
    request_tainted = _taint.propagate(func, _taint.is_request_source)
    ccids |= request_tainted
    return ccids


def _references_ccid(node, ccids):
    """True when the expression carries a client-controlled value."""
    if node is None:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in ccids:
            return True
        if _taint.is_request_source(sub):
            return True
    return False


def _is_object_fetch(call, ccids):
    """Sink shapes (v1 — deliberately narrow, each documented):

    S1 ``Model.query.get(<ccid>)``            — SQLAlchemy legacy
    S2 ``Model.get_or_404(<ccid>)`` / first_or_404 — Flask-SQLAlchemy
    S3 ``Model.query.filter_by(id=<ccid>)``   — keyword lookup
    S4 ``Model.query.filter(Model.id == <ccid>)`` — compare lookup
    S5 ``db.session.get(Model, <ccid>)``      — SQLAlchemy 2.0
    """
    if not isinstance(call.func, ast.Attribute):
        return None
    attr = call.func.attr
    receiver_root, receiver_attrs = _attr_chain(call.func.value)

    # S2 — get_or_404 family is model-only by name.
    if attr in {"get_or_404", "first_or_404"} and call.args:
        if _references_ccid(call.args[0], ccids):
            return "S2"
        return None

    # S1 — <X>.query.get(<ccid>)
    if attr == "get" and receiver_attrs and receiver_attrs[-1] == "query" \
            and call.args and _references_ccid(call.args[0], ccids):
        return "S1"

    # S5 — session.get(Model, <ccid>) — two-arg form only, so a plain
    # dict-like session.get(key) never fires.
    if attr == "get" and receiver_root in {"session", "db"} \
            and "query" not in receiver_attrs and len(call.args) >= 2 \
            and _references_ccid(call.args[1], ccids):
        return "S5"

    # S3 — filter_by(id=<ccid>, ...) — any named keyword keyed by ccid.
    if attr == "filter_by" and any(
        kw.arg is not None and _references_ccid(kw.value, ccids)
        for kw in call.keywords
    ):
        return "S3"

    # S4 — filter(Model.id == <ccid>) — a Compare whose either side
    # carries the client-controlled value.
    if attr == "filter":
        for arg in call.args:
            if isinstance(arg, ast.Compare):
                if _references_ccid(arg.left, ccids) or any(
                    _references_ccid(c, ccids) for c in arg.comparators
                ):
                    return "S4"
    return None


def _fetch_is_identity_scoped(call):
    """The fetch itself filters by the requesting identity (P2). The
    identity may sit inside a Compare (``filter(User.id ==
    current_user.id)``), so the arguments are walked, not just
    inspected at the top level."""
    args = list(call.args) + [kw.value for kw in call.keywords]
    for arg in args:
        for sub in ast.walk(arg):
            if is_identity_expr(sub):
                return True
    return False


def _has_explicit_refusal(nodes):
    """abort(4xx...) or raising a refusal exception (P3)."""
    for node in nodes:
        if isinstance(node, ast.Call):
            func = node.func
            fname = None
            if isinstance(func, ast.Name):
                fname = func.id
            elif isinstance(func, ast.Attribute):
                fname = func.attr
            if fname == "abort":
                for arg in node.args:
                    if isinstance(arg, ast.Constant) \
                            and isinstance(arg.value, int) \
                            and arg.value >= 400:
                        return True
                code_kw = None
                for kw in node.keywords:
                    if kw.arg in {"code", "status", "status_code"}:
                        code_kw = kw.value
                if isinstance(code_kw, ast.Constant) \
                        and isinstance(code_kw.value, int) \
                        and code_kw.value >= 400:
                    return True
        if isinstance(node, ast.Raise):
            exc = node.exc
            exc_args = None
            if isinstance(exc, ast.Call):
                exc_args = exc
                exc = exc.func
            if isinstance(exc, (ast.Name, ast.Attribute)):
                root, attrs = _attr_chain(exc)
                name = attrs[-1] if attrs else root
                if name in REFUSAL_NAMES:
                    return True
                if isinstance(exc, ast.Name) and exc.id in REFUSAL_NAMES:
                    return True
                # FastAPI idiom: HTTPException(status_code=403) — a
                # refusal when the status proves an authorization
                # decision (4xx); a 200/3xx status is not one.
                if name == "HTTPException" and exc_args is not None:
                    for kw in exc_args.keywords:
                        if kw.arg == "status_code" \
                                and isinstance(kw.value, ast.Constant) \
                                and isinstance(kw.value.value, int) \
                                and kw.value.value >= 400:
                            return True
    return False


def _has_ownership_compare(nodes):
    """owner/user_id/... compared against the requesting identity (P4)."""
    for node in nodes:
        if not isinstance(node, ast.Compare):
            continue
        sides = [node.left] + list(node.comparators)
        for side in sides:
            if not isinstance(side, ast.Attribute):
                continue
            if side.attr not in OWNER_ATTRS:
                continue
            other = [s for s in sides if s is not side]
            if any(is_identity_expr(o) for o in other):
                return True
    return False


def collect_findings(tree):
    """Run the authorization-boundary pass over a parsed module.

    Returns finding dicts (line/rule/severity/message) — ONE per
    unprotected handler, at the first fetch site.
    """
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not _is_route_handler(node):
            continue
        nodes = list(_subtree_without_nested_defs(node))
        ccids = _client_controlled(node, nodes)
        if not ccids:
            continue

        # P1 — authorization decorator anywhere on the handler.
        deco_names = _decorator_names(node)
        protected = False
        for name in deco_names:
            leaf = name.rsplit(".", 1)[-1]
            if leaf in AUTHZ_DECORATORS or name in AUTHZ_DECORATORS:
                protected = True
        if protected:
            continue

        first_fetch = None
        for sub in nodes:
            if not isinstance(sub, ast.Call):
                continue
            shape = _is_object_fetch(sub, ccids)
            if shape is None:
                continue
            if first_fetch is None:
                first_fetch = (sub, shape)
            if _fetch_is_identity_scoped(sub):
                protected = True
        if protected or first_fetch is None:
            continue

        if _has_explicit_refusal(nodes):
            continue
        if _has_ownership_compare(nodes):
            continue

        call, shape = first_fetch
        findings.append({
            "line": getattr(call, "lineno", 0),
            "rule": RULE_ID,
            "severity": "medium",
            "message": (
                "Object fetched by a client-controlled identifier "
                f"({shape}) with no authorization signal in this "
                "handler — verify object-level ownership checks "
                "(BOLA / OWASP API #1). Candidate finding: middleware "
                "or view-wrapper authorization outside this function "
                "is invisible to static analysis."
            ),
        })
    return findings
