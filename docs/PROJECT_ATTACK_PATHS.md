# Project-level attack-path analysis (experimental)

The `mizan.project_attack_paths.analyze_project_attack_paths` API adds a
conservative first cross-module slice for Python projects.

It currently recognizes only:
- explicit direct calls bound through top-level `import` or `from ... import`
  statements, including supported aliases, to a uniquely defined function declared directly in the module body;
- direct input/request-source expressions (or simple local-name aliases) passed
  as positional or named arguments; and
- straight-line use of the corresponding callee parameter, or a simple alias,
  as an argument to the currently recognized SQL, process, or dynamic-evaluation
  sinks.

Example:

```python
from mizan.project_attack_paths import analyze_project_attack_paths

result = analyze_project_attack_paths({
    "entry.py": "from worker import run\nrun(input())\n",
    "worker.py": (
        "import subprocess\n"
        "def run(command):\n"
        "    subprocess.run(command, shell=True)\n"
    ),
})
report = result.to_dict()
```

This is a static candidate, not proof of import binding, call execution,
runtime reachability, or exploitability. Imports are resolved from the
provided relative Python paths; relative imports, star imports, and function-local imports are reported
as unresolved. Import aliases are resolved in source order; later assignments
that shadow an imported name invalidate that binding. Function definitions nested under module-level control flow (such as `if`,
`try`, and loops) are not treated as unconditional exports; they produce
`conditional_module_function_not_exported` diagnostics and make the result
partial. Function-local parameters,
assignments, imports, nested function names, and nested class names shadow module
imports; comprehension targets do not leak into the enclosing function scope.
A missing submodule beneath a package present in the supplied snapshot is
reported as `internal_module_not_in_snapshot` and makes the result partial;
imports whose top-level package is absent remain outside the analysis boundary.
Calls using starred arguments or keyword expansion are not bound. Direct imported
calls can now propagate explicit argument-to-parameter bindings across multiple
function and module boundaries, with a bounded call depth and a per-candidate
`call_path` evidence sequence. Cycles are detected on the active interprocedural
trace and reported as `interprocedural_cycle_detected`; the result is partial
when a cycle is encountered. Dynamic dispatch, interprocedural return flow,
sanitizers, and control-flow joins are not modeled. Unsupported control flow is
reported as a diagnostic. No project source is imported or executed.
File, candidate, call-depth, work-node, path-expansion, source-byte, and
wall-clock budgets are validated. Budget exhaustion stops further exploration
and returns `partial` with a reason while preserving candidates already proven.
A caller-supplied cancellation check is polled at analysis checkpoints; its
cancellation also preserves prior evidence. The source-byte budget bounds input
size and the work-node budget bounds traversal work; neither is a claim of a
hard process-RSS memory ceiling. Candidate truncation is reported only when
the cap is exceeded.

The existing single-file analyzer remains the source of same-scope findings;
this API is a separate first step and does not replace it.
