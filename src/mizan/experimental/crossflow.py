"""7-H experimental engine — function-scoped, cross-module taint flow.

Isolated by design (see ``__init__.py``): this module is NOT imported by
the product scan path. It exists to measure one question on a frozen
corpus with a written decision afterwards:

    does function-boundary precision plus cross-module summary flow add
    enough adjudicated true positives to justify the cost — versus the
    shipped single-file, module-scope PoC in ``taint.py``?

Design (prototype scope, recorded honestly in the decision memo):

  * Same two source families as ``taint.py``: ``input()``/``sys.argv``
    (input) and ``request.<data-attr>`` chains (request).
  * Same two sinks as the product rules ``request-to-sql`` and
    ``path-traversal``: ``.execute(<request-tainted>)`` and
    ``open(<input-tainted>)`` — family semantics identical to the
    product, so deltas are attributable to analysis precision only.
  * Function scopes: a name assigned inside one function does NOT taint
    the same-named local of another function. Module-scope taints are
    computed from a function-stripped tree (class-level statements stay
    at module scope — recorded approximation).
  * Family-aware summaries: per function, ``ret_request``/``ret_input``
    (return tainted by which family) and family-tagged parameter taint.
    A resolved call site pushes argument taint into callee parameters
    (per family) and pulls callee return taint back (per family).
    Bounded fixpoint across modules.
  * Unresolvable calls (dynamic dispatch, methods on unknown objects)
    are NOT propagated — measured as a recall limit, not hidden.

This engine MUST NOT import analyzer.py.
"""

import ast
import copy

from .. import taint as _poc

_MAX_CROSS_PASSES = 8
_MAX_FN_PASSES = 20


class Finding:
    """Sink hit comparable with the product rule findings."""

    __slots__ = ("file", "line", "rule", "reason")

    def __init__(self, file, line, rule, reason):
        self.file = file
        self.line = line
        self.rule = rule
        self.reason = reason

    def as_tuple(self):
        return (self.file, self.line, self.rule)


class _StripFunctions(ast.NodeTransformer):
    """Remove function bodies so module-scope propagation sees only
    module/class-level statements."""

    def visit_FunctionDef(self, node):  # noqa: D102
        return None

    def visit_AsyncFunctionDef(self, node):  # noqa: D102
        return None


class FunctionInfo:
    """One function and what the engine knows about it."""

    __slots__ = ("node", "module", "key", "params", "ret_request",
                 "ret_input", "param_req", "param_inp", "calls", "sinks",
                 "tainted_req", "tainted_inp")

    def __init__(self, node, module):
        self.node = node
        self.module = module
        self.key = f"{module}::{node.name}"
        self.params = [a.arg for a in node.args.args]
        self.ret_request = False     # returns a request-family taint
        self.ret_input = False       # returns an input-family taint
        self.param_req = set()       # params tainted by request-family args
        self.param_inp = set()       # params tainted by input-family args
        self.calls = []              # call nodes in the body
        self.sinks = []              # (call_node, rule, reason) in body
        self.tainted_req = frozenset()
        self.tainted_inp = frozenset()


class _Module:
    __slots__ = ("path", "tree", "functions", "module_taints",
                 "module_taints_input", "import_map", "ml_tainted_req",
                 "ml_tainted_inp", "ml_calls")

    def __init__(self, path, tree):
        self.path = path
        self.tree = tree
        self.functions = {}          # by bare function name
        self.module_taints = frozenset()        # request family, module scope
        self.module_taints_input = frozenset()  # input family, module scope
        self.import_map = {}         # local call name -> function key
        self.ml_tainted_req = frozenset()
        self.ml_tainted_inp = frozenset()
        self.ml_calls = []


def _resolve_call(mod, call_node):
    """Resolve a call to a known function key or None.

    Resolvable: ``f(...)`` where ``f`` is a module-level def or an
    imported-from function; ``m.f(...)`` where ``m`` is a plain module
    import (bound to that module's function of the same name).
    Everything else (methods, dynamic, builtins) unresolvable.
    """
    func = call_node.func
    if isinstance(func, ast.Name):
        key = mod.import_map.get(func.id)
        if key is not None:
            return key
        if func.id in mod.functions:  # same-module function
            return mod.functions[func.id].key
        return None
    if isinstance(func, ast.Attribute):
        base = func.value
        if isinstance(base, ast.Name):
            return mod.import_map.get(f"{base.id}.{func.attr}")
        return None
    return None


class CrossFlowEngine:
    """Corpus-level engine: modules -> function summaries -> cross flow."""

    def __init__(self):
        self.modules = {}
        self.findings = []
        self._by_key = {}
        self._unresolved = 0  # measured recall limit (counted, not hidden)

    # ---------- corpus loading ----------

    def add_module(self, path, tree):
        mod = _Module(path, tree)
        # NodeTransformer mutates in place: strip a DEEP COPY so the
        # original tree keeps its function bodies.
        stripped = _StripFunctions().visit(copy.deepcopy(tree))
        ast.fix_missing_locations(stripped)
        mod.module_taints = _poc.propagate(stripped, _poc.is_request_source)
        mod.module_taints_input = _poc.propagate(
            stripped, _poc.is_input_source)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = FunctionInfo(node, path)
                mod.functions[node.name] = fn
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    mod.import_map[alias.asname or alias.name] = (
                        f"{node.module}::{alias.name}")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.asname or alias.name.split(".")[0]
                    mod.import_map[f"{name}.*"] = alias.name
        self.modules[path] = mod
        return mod

    def _register_targets(self):
        """Bind ``module::func`` import targets to loaded modules (by
        basename — a corpus scan is per repository, as the product scans)."""
        base = {p.rsplit("/", 1)[-1].rsplit(".", 1)[0]: p
                for p in self.modules}
        for mod in self.modules.values():
            for local, target in list(mod.import_map.items()):
                if local.endswith(".*"):
                    continue  # plain module import handled below
                tmod, tfn = target.split("::", 1)
                path = base.get(tmod)
                if path is None:
                    mod.import_map.pop(local, None)
                    self._unresolved += 1
                    continue
                if tfn in self.modules[path].functions:
                    mod.import_map[local] = self.modules[path].functions[
                        tfn].key
                else:
                    mod.import_map.pop(local, None)
                    self._unresolved += 1
            # plain module imports: ``import db`` binds every function of
            # db.py under ``db.<name>`` (prototype: same-name only)
            for local, _target in list(mod.import_map.items()):
                if not local.endswith(".*"):
                    continue
                tmod = local[:-2]
                path = base.get(tmod)
                if path is None:
                    mod.import_map.pop(local, None)
                    continue
                for tfn, fn in self.modules[path].functions.items():
                    mod.import_map[f"{tmod}.{tfn}"] = fn.key

    # ---------- sink mirroring ----------

    def _note_sink(self, mod, node, sinks, req_taints, inp_taints):
        """Mirror of the two product sink shapes with explicit taint sets,
        PLUS the experimental capability: a resolved call with a tainted
        return taints its call expression (per family)."""
        name = None
        if isinstance(node.func, ast.Attribute):
            name = node.func.attr
        elif isinstance(node.func, ast.Name):
            name = node.func.id
        req_hit = inp_hit = False
        if node.args:
            arg0 = node.args[0]
            call_req, call_inp = self._call_returns(mod, arg0)
            req_hit = _poc.expr_tainted(arg0, req_taints,
                                        _poc.is_request_source) or call_req
            inp_hit = _poc.expr_tainted(arg0, inp_taints,
                                        _poc.is_input_source) or call_inp
        if name in {"execute", "executemany", "executescript"} and node.args \
                and req_hit:
            sinks.append((node, "request-to-sql", "request-source"))
        if name == "open" and node.args and not isinstance(
                node.func, ast.Attribute) and inp_hit:
            sinks.append((node, "path-traversal", "input-source"))

    def _call_returns(self, mod, node):
        """(request, input) family flags for call expressions inside
        ``node`` whose resolved callee has a tainted return."""
        req = inp = False
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                key = _resolve_call(mod, sub)
                if key is None:
                    continue
                fn = self._by_key.get(key)
                if fn is not None:
                    req = req or fn.ret_request
                    inp = inp or fn.ret_input
        return req, inp

    # ---------- per-function analysis ----------

    def _analyze_fn(self, mod, fn):
        """Dual-family fixpoint inside one function body.

        Starts from module-scope taints plus family-tagged
        ``fn.param_req``/``fn.param_inp``. Recomputes names, return
        summaries and sink hits; assigns them onto ``fn``.
        """
        pairs, calls = [], []
        for node in ast.walk(fn.node):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                value = getattr(node, "value", None)
                if value is None:
                    continue
                pairs.append((_poc._assign_targets(node), value))
            elif isinstance(node, ast.For):
                pairs.append((_poc._assign_targets(node), node.iter))
            elif isinstance(node, ast.Call):
                calls.append(node)

        tainted_req = set(fn.param_req)
        tainted_inp = set(fn.param_inp)
        for _ in range(_MAX_FN_PASSES):
            grew = False
            for targets, value in pairs:
                if not targets:
                    continue
                call_req, call_inp = self._call_returns(mod, value)
                newly = False
                if (_poc.expr_tainted(value, tainted_req,
                                      _poc.is_request_source) or call_req) \
                        and not set(targets) <= tainted_req:
                    tainted_req.update(targets)
                    newly = True
                if (_poc.expr_tainted(value, tainted_inp,
                                      _poc.is_input_source) or call_inp) \
                        and not set(targets) <= tainted_inp:
                    tainted_inp.update(targets)
                    newly = True
                if newly:
                    grew = True
            if not grew:
                break

        ret_request = ret_input = False
        for node in ast.walk(fn.node):
            if isinstance(node, ast.Return) and node.value is not None:
                call_req, call_inp = self._call_returns(mod, node.value)
                if _poc.expr_tainted(node.value, tainted_req,
                                     _poc.is_request_source) or call_req:
                    ret_request = True
                if _poc.expr_tainted(node.value, tainted_inp,
                                     _poc.is_input_source) or call_inp:
                    ret_input = True

        base_req = (set(mod.module_taints) | tainted_req
                    | set(fn.param_req))
        base_inp = (set(mod.module_taints_input) | tainted_inp
                    | set(fn.param_inp))
        sinks = []
        for node in calls:
            self._note_sink(mod, node, sinks, base_req, base_inp)
        fn.tainted_req = frozenset(tainted_req)
        fn.tainted_inp = frozenset(tainted_inp)
        fn.calls = calls
        fn.sinks = sinks
        fn.ret_request = ret_request
        fn.ret_input = ret_input

    # ---------- module-level statements ----------

    def _module_level_nodes(self, mod):
        """AST nodes living outside every function body."""
        fn_nodes = set()
        for fn in mod.functions.values():
            for n in ast.walk(fn.node):
                fn_nodes.add(id(n))
        return fn_nodes

    def _analyze_module_level(self, mod):
        """Dual-family fixpoint on module-level statements; also collects
        module-level call sites for the cross-flow push."""
        fn_nodes = self._module_level_nodes(mod)
        pairs, calls = [], []
        for node in ast.walk(mod.tree):
            if id(node) in fn_nodes:
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                value = getattr(node, "value", None)
                if value is None:
                    continue
                pairs.append((_poc._assign_targets(node), value))
            elif isinstance(node, ast.For):
                pairs.append((_poc._assign_targets(node), node.iter))
            elif isinstance(node, ast.Call):
                calls.append(node)
        tainted_req, tainted_inp = set(), set()
        for _ in range(_MAX_FN_PASSES):
            grew = False
            for targets, value in pairs:
                if not targets:
                    continue
                call_req, call_inp = self._call_returns(mod, value)
                newly = False
                if (_poc.expr_tainted(value, tainted_req,
                                      _poc.is_request_source) or call_req) \
                        and not set(targets) <= tainted_req:
                    tainted_req.update(targets)
                    newly = True
                if (_poc.expr_tainted(value, tainted_inp,
                                      _poc.is_input_source) or call_inp) \
                        and not set(targets) <= tainted_inp:
                    tainted_inp.update(targets)
                    newly = True
                if newly:
                    grew = True
            if not grew:
                break
        return tainted_req, tainted_inp, calls

    # ---------- driver ----------

    def run(self):
        self._register_targets()
        self._by_key = {}
        for mod in self.modules.values():
            for fn in mod.functions.values():
                self._by_key[fn.key] = fn
        for mod in self.modules.values():
            for fn in mod.functions.values():
                self._analyze_fn(mod, fn)
            req, inp, calls = self._analyze_module_level(mod)
            mod.ml_tainted_req = frozenset(req)
            mod.ml_tainted_inp = frozenset(inp)
            mod.ml_calls = calls

        # cross-module fixpoint: argument taint -> callee parameters (per
        # family); callee return taint -> call-site expressions (per
        # family, via _call_returns inside the analyses). Bounded passes.
        for _ in range(_MAX_CROSS_PASSES):
            changed = False
            for mod in self.modules.values():
                caller_req = (set(mod.module_taints)
                              | set(mod.ml_tainted_req))
                caller_inp = (set(mod.module_taints_input)
                              | set(mod.ml_tainted_inp))
                for call in mod.ml_calls:
                    changed = self._push_call(mod, call, caller_req,
                                              caller_inp, changed)
                for fn in mod.functions.values():
                    caller_req = (set(mod.module_taints)
                                  | set(fn.tainted_req))
                    caller_inp = (set(mod.module_taints_input)
                                  | set(fn.tainted_inp))
                    for call in fn.calls:
                        changed = self._push_call(mod, call, caller_req,
                                                  caller_inp, changed)
            if not changed:
                break
            # recompute all summaries with the new parameter taints
            for mod in self.modules.values():
                for fn in mod.functions.values():
                    before = (fn.ret_request, fn.ret_input,
                              fn.tainted_req, fn.tainted_inp)
                    self._analyze_fn(mod, fn)
                    after = (fn.ret_request, fn.ret_input,
                             fn.tainted_req, fn.tainted_inp)
                    if before != after:
                        changed = True
                req, inp, calls = self._analyze_module_level(mod)
                if (frozenset(req) != mod.ml_tainted_req
                        or frozenset(inp) != mod.ml_tainted_inp):
                    changed = True
                mod.ml_tainted_req = frozenset(req)
                mod.ml_tainted_inp = frozenset(inp)
                mod.ml_calls = calls
            if not changed:
                break

        # final findings
        self.findings = []
        for mod in self.modules.values():
            for fn in mod.functions.values():
                for node, rule, reason in fn.sinks:
                    self.findings.append(Finding(
                        mod.path, node.lineno, rule, reason))
            # module-level sinks
            fn_nodes = self._module_level_nodes(mod)
            base_req = set(mod.module_taints) | set(mod.ml_tainted_req)
            base_inp = set(mod.module_taints_input) | set(mod.ml_tainted_inp)
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.Call) and id(node) not in fn_nodes:
                    sink_list = []
                    self._note_sink(mod, node, sink_list, base_req, base_inp)
                    for sn, rule, reason in sink_list:
                        self.findings.append(Finding(
                            mod.path, node.lineno, rule, reason))
        return self.findings

    def _push_call(self, mod, call, req_taints, inp_taints, changed):
        """One push step: tainted call args taint callee parameters, with
        the taint family preserved. Returns updated ``changed``."""
        key = _resolve_call(mod, call)
        if key is None:
            return changed
        callee = self._by_key.get(key)
        if callee is None:
            return changed
        for i, arg in enumerate(call.args):
            if i >= len(callee.params):
                continue
            if _poc.expr_tainted(arg, req_taints, _poc.is_request_source) \
                    and callee.params[i] not in callee.param_req:
                callee.param_req.add(callee.params[i])
                changed = True
            if _poc.expr_tainted(arg, inp_taints, _poc.is_input_source) \
                    and callee.params[i] not in callee.param_inp:
                callee.param_inp.add(callee.params[i])
                changed = True
        return changed


def scan_corpus(files):
    """files: iterable of (path, source_text). Returns list[Finding].

    One call = one repository (imports resolve by module basename within
    the corpus, mirroring per-repository product scans).
    """
    engine = CrossFlowEngine()
    for path, text in files:
        try:
            engine.add_module(path, ast.parse(text))
        except SyntaxError:
            continue  # unparseable files are out of engine scope
    return engine.run()
