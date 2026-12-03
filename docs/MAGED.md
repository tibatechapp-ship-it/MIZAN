# MAGED — MIZAN's evidence-preserving meta-scanner

MAGED is the unified synthesis layer over MIZAN's existing read-only
specialist scanners. It is not a replacement for their detection logic:
it runs the established suite once, keeps the provenance of each result,
deduplicates identical findings with MIZAN's canonical fingerprint, and
reports coverage gaps explicitly.

## Run

```bash
mizan maged .
mizan maged . --output reports/maged.json
mizan maged . --jobs 6
mizan maged . --gate critical,high
```

The read-only `MIZAN Automated Scan` pull-request workflow also runs MAGED
with `--gate critical,high` and uploads `maged_report.json` beside the
existing SAST report artifact. The step uses only the ephemeral `GITHUB_TOKEN` with the job's `contents: read`
permission (no repository secrets) and runs
even if the earlier SAST step fails, so the unified report remains available
for diagnosis.

Exit behavior:

- `0`: complete scan, no blocking findings (with `--gate`) or complete-clean
  report (without `--gate`).
- `1`: complete scan with findings when the gate is enabled and a blocking
  finding exists; without a gate, a complete scan with findings also exits 1.
- `2`: incomplete coverage, missing required scanner, or scanner/process
  failure. An incomplete report never becomes a clean pass.

## What MAGED combines

The required sections are analysis, project detection, source scanner,
Git, CI/CD, containers, infrastructure-as-code, dependencies/OSV,
change-risk, and documentation intelligence.

The result schema is `mizan.maged.v1` (published at `docs/schemas/maged.v1.json`, with a report/schema drift test) and contains:

- `coverage`: required sections, missing sections, failed scanners, incomplete sources, and explicit numerator/denominator metrics for scanner sections, files, languages, and rules. File/language/rule dimensions remain `unknown` until scanner-native eligible/analyzed counters exist; the frozen 29-rule fixture corpus is not substituted for live repository rule coverage.
- `findings`: stable groups with the canonical fingerprint, normalized severity, originating scanner sections/engines, and a separate `risk_assessment` that keeps severity, confidence, reachability, and impact distinct.
- `summary`: unique finding count, counts by severity, and the number of risk assessments that remain not assessed.
- `correlation`: bounded candidate clusters based only on exact shared repository-relative file paths, exact dependency ecosystem/package identity, or exact vulnerability identifiers.
- `conflicts`: same-fingerprint severity disagreements with the original scanner sources preserved; MAGED requires review and never chooses a winning severity.
- `security_graph`: bounded typed nodes and edges for findings, repository-relative files, dependency identities, vulnerability identifiers, and validated static-flow source/sink locations;
- `flow_paths`: static Python source-to-sink evidence paths only when the analyzer supplies source lines and a matching sink line; these do not claim runtime exploitability. Paths are accepted only from the MIZAN AST Analyzer, after verifying the repository-relative `.py` file exists, source/sink line bounds are consistent, and the path stays inside the scanned root. Emission is capped at 2,000; `flow_paths_truncated` exposes any cap hit.
- `interpretation`: explicit evidence and scope limitations.

## Evidence rules

1. The `security_graph` is an evidence index, not an attack graph. Edges encode only explicit associations (`located-in`, `references-dependency`, `references-vulnerability`) or source/sink locations already validated in `flow_paths`. It does not infer dependency call reachability, causal transitions, exploit chains, or attacker movement. The graph is capped at 5,000 nodes and 10,000 edges; `state=partial` and `truncated=true` expose a cap hit. `causal_edges_claimed` is fixed at zero.

2. Duplicate findings are grouped using the same canonical fingerprint and
   normalized severity used by MIZAN's gate. A repeated finding is not counted
   as a second vulnerability.
3. Every grouped finding retains its scanner-section provenance.
4. Repeated reports are not treated as independent evidence. MAGED does not
   increase confidence merely because two sections mention the same issue.
   In particular, the analysis and source-scanner sections may share the same
   analysis snapshot.
5. MAGED projects findings onto an allowlisted report shape. It does not copy
   arbitrary scanner fields such as source snippets or secret values. Every
   emitted string field is passed through the report redactor.
6. Before printing or writing JSON, the CLI scans the serialized report for
   remaining secret-shaped values. If any pattern remains, it blocks output
   and returns exit code 2; it does not write a partial report.
7. Incomplete coverage includes bounded, redacted reason details for unresolved
   dependencies and vulnerability-feed errors. The report does not dump raw
   scanner payloads or arbitrary exception text.
8. A missing required scanner, failed scanner, unresolved coverage condition,
   or incomplete source keeps the overall state at `incomplete`.

## Safety and limitations

MAGED is read-only: it does not execute repository code, deploy infrastructure,
call cloud control planes, modify repository files, approve pull requests, or
remediate findings. It redacts emitted strings and applies a final serialized-
report secret scan before output. It does not establish exploitability, runtime reachability, or
comprehensive coverage beyond the documented scope of each underlying
scanner. Findings remain candidates for human verification.

MAGED also indexes exact shared-file and shared-dependency evidence into
review candidates (shared files, dependencies, and vulnerability IDs). These clusters are not causal links or attack paths; no
reachability, taint flow, exploitability, or confidence increase is inferred. If the same canonical fingerprint is reported at different severities, MAGED emits a `severity-disagreement` conflict with each original severity and scanner source; it does not choose a winner. The Python taint rules also carry source-line provenance into `flow_paths`; the path must match the finding's sink line and declared single-file static-analysis scope.
The cluster count is bounded; if the limit is reached, `correlation.state`
is `partial` and `correlation.truncated` is true.

MAGED's strength is orchestration, provenance, deduplication, cautious
evidence indexing, and honest coverage accounting—not an unsupported claim
that the union of static scanners can prove a system secure.


## Dependency reachability evidence (2026-12-03)

MAGED now emits `dependency_reachability` from the existing offline dependency
inventory and the existing static import collector. It groups exact
ecosystem/package identities and keeps these facts separate:

- `declaration=declared`: at least one manifest record exists.
- `lock_status=locked`: at least one exact lockfile-provenance record exists.
- `import_status=import-referenced`: the supported static import collector
  matched the package name or a documented alias, with the exact repository-relative source files listed in `matched_source_files` (up to 50 per dependency).
- `import_status=not-import-referenced`: no match appeared in the scanned
  supported source set. This is not proof of runtime absence or safety.
- `import_status=not-evaluable`: unsupported ecosystem or no supported
  source files were available.

The output is capped at 5,000 distinct ecosystem/package identities; a cap hit
sets `state=partial` and `truncated=true`. Import matches are now attributed to exact repository-relative source files. The source scan is capped at 20,000 files and 1,000,000 dependency/file comparisons; either cap makes the report partial, and absence after incomplete coverage is `not-evaluable`. Per-dependency file lists are capped at 50 with an explicit truncation flag. Python literal `importlib.import_module("pkg")` and `__import__("pkg")` calls are reported separately as `literal-dynamic-import-referenced`, with their own source-file list. Non-literal dynamic loading, aliased loader functions, reflection, plugin loading, re-exports, dependency-internal calls, package submodules with nonstandard names, and runtime execution remain outside this evidence. No dependency edges are interpreted as causal or as an
exploit path, and no severity is changed by this summary.


## Cross-file Python reference evidence (2026-12-03)

MAGED now includes `cross_file_references`, a bounded static index for
Python modules inside the scanned repository. It records exact local module
imports, imported symbols that exist in the target module's top-level
definitions, and direct call sites for those imported symbols. Every resolved
reference carries source/target module and file, line number, and an explicit
`resolved-in-repo` status. Unresolved imports and star imports are retained
as unresolved evidence rather than guessed.

The index is limited to 5,000 source files, 2 MB per file, 50 MB total source bytes, 500,000 AST nodes, and 50,000
references. Oversized files are skipped and make the index partial. Hitting a file, AST, or reference bound makes the index partial.
Parse errors are reported separately and make coverage partial. File, AST-node,
and reference truncation causes are reported independently. It does not resolve external packages,
dynamic imports, reflection, re-exports, arbitrary attribute chains, or runtime
dispatch. A local module with the same basename is not used as a fallback for
an unrelated import path. Cycles are indexed as edges and are not recursively
executed. This output is static reference evidence only: it does not establish
runtime reachability, causality, exploitability, or an attack path.


Resolved cross-file Python references are also projected into `security_graph`
as `module` and `symbol` nodes with explicit `imports-module`,
`references-symbol`, and `calls-symbol` edges. Unresolved references are
kept in the separate `cross_file_references.unresolved_references` list and
are not drawn as resolved graph edges. These typed static-reference edges
remain non-causal and do not imply runtime execution or attack paths.


### Interprocedural Python call-site evidence

The cross-file index now resolves two narrowly defined call forms when the
target is an exact in-repository top-level Python function:
- direct calls through an imported symbol (including an import alias), e.g.
  `from service import run as execute; execute()`;
- one-level module-qualified calls through an imported module alias, e.g.
  `import service as svc; svc.run()`.

Each call-site record carries its source line and column, target module/file,
symbol, call form, and resolution kind. The Security Graph preserves a
`call-site` node between the source module and target symbol so the source
location is not collapsed into a generic module edge.

This is deliberately not a general call graph. Only module-scope imports are
promoted to cross-file aliases; an unaliased dotted import is not mistaken for
a package-object alias. Function-local imports, ambiguous package attribute-versus-submodule imports,
attribute chains, instance methods, inherited methods, re-exports, dynamic
dispatch, reflection,
and lexically ambiguous name bindings are not resolved. Local parameter,
assignment, and import bindings conservatively suppress a candidate call. A call is emitted only
when the target is a top-level function definition; imported constants and
classes are not treated as function calls. These edges remain static evidence,
not proof that a call executes at runtime.


### Python src-layout resolution

The module resolver recognizes the conventional `src/` import root. For
example, `src/mizan/service.py` is indexed as `mizan.service`, and imports
such as `from mizan.service import run` resolve to that exact file. If the
same module path exists under multiple recognized roots, resolution remains
unresolved rather than choosing one.


### Caller-to-callee function graph

Resolved call-site records now identify the enclosing caller scope (module or
function), caller qualified name and definition line, and target top-level
function definition line. Security Graph represents function callers and
callees as `function` nodes, retaining each `call-site` node between them
with directed `contains-call-site` and `calls-function` edges. This is a
static direct-call graph projection only; it does not imply runtime execution,
control-flow feasibility, or argument/return-value propagation.


### Bounded static call-chain composition

The Python reference index composes resolved function-to-function call-site
records into candidate chains. A chain contains the ordered function identities,
call-site IDs, source line numbers, depth, and a cycle indicator. Composition is
limited to depth 8, 1,000 emitted paths, and 100,000 expansion steps. Hitting a
limit marks the report partial. Cycles are reported without recursive execution.
Chains are static reference compositions only; they do not prove that a function
executes, that a path is feasible, or that data reaches a sink.


### Conservative imported class-method references

The resolver also recognizes a one-level method call written directly through
an imported local class alias (for example, `from service import Worker as W`
followed by `W.run()`) when the method is defined directly in that exact
top-level class. The target class and method definition line are preserved.
Inheritance, re-exports, instance-variable type inference, chained attributes,
and dynamic dispatch remain unresolved. This is static reference evidence and
does not establish whether the call is valid or executes at runtime.


Security Graph labels an exactly resolved imported class method as
`scope=class-method` and retains its class name; it is not mislabeled as a
top-level function. This remains a syntactic target reference, not evidence
of an instantiated receiver or successful runtime dispatch.


### Lexical Python receiver and bounded inheritance evidence

The cross-file index now recognizes self.method() and cls.method() only
inside a method directly nested in a top-level class, and only when the
receiver is the exact first positional parameter (self or cls) and is
not rebound in that method. The caller class/method, receiver form, and
target definition are retained in each call-site record. A self receiver is
rejected on an explicit staticmethod or classmethod; a cls receiver requires
an explicit classmethod decorator. Decorator aliases and computed decorators
remain unresolved.

For inherited methods, resolution is limited to one explicit, statically
named base class. The base must resolve either to a class defined in the same
indexed module or to an exactly imported local class symbol. The target is
the method definition on that base class. Multiple inheritance, unresolved
or external bases, deeper inheritance chains, metaclasses, descriptors,
mixins, overrides requiring runtime MRO, and arbitrary instance-variable type
inference remain unresolved. Direct methods on the current class are resolved
without consulting bases.

Resolved receiver calls join the existing bounded call-chain composer and are
projected into Security Graph with caller class/method, receiver kind, and
inheritance depth. These records remain static syntax evidence: they do not
prove an object was instantiated, a method was dispatched, or a call executed
at runtime.


### Qualified bases and method descriptor semantics

A single base may also be resolved through an exact module import alias
(`import base as models`, then `class Child(models.Base)`). The module alias
must not be rebound, the target module must be indexed locally, and the named
base class must be defined there. No dotted attribute evaluation, re-export
guessing, or external resolution is attempted.

Method descriptor classification is conservative: undecorated methods are
treated as instance methods; only exact built-in `@classmethod` and
`@staticmethod` decorator spellings receive those descriptor labels. Other
decorators are treated as unknown. A `cls` receiver can target only a known
class or static method, not an instance method. The descriptor kind is retained
in call-site evidence and Security Graph. This is syntactic classification,
not runtime descriptor execution.

## Independent scan and evidence contracts (2026-12-03)

The MAGED report remains backward-compatible as `mizan.maged.v1`. Three reusable component contracts are now published separately:

- `mizan.finding.v1` (`docs/schemas/finding.v1.json`) defines a candidate record with a separate finding/group identity, canonical fingerprint, normalized severity, scanner-section provenance and evidence references. It does not invent confidence.
- `mizan.scan.v1` (`docs/schemas/scan.v1.json`) defines a stable scan-run ID, engine/version, lifecycle state, mode, target revision, required/completed/missing/failed coverage sections, and references to finding/evidence IDs. A `complete-clean` scan is invalid when coverage is partial or any required section is missing/failed. Read-only mode requires `execution_performed=false`.
- `mizan.evidence.v1` (`docs/schemas/evidence.v1.json`) defines evidence kind, originating engine and rule/version, source section, safe repository-relative locator, bounded observation summary, collection time, validation state/method, limitations, and redaction state/policy. It rejects arbitrary extra fields and absolute/traversal paths.

These schemas are additive contracts. `mizan maged --contracts-output PATH` exports a companion bundle containing one scan envelope, finding candidates and occurrence-level evidence records, while the default `mizan.maged.v1` output remains unchanged. Scan IDs are generated per export; evidence IDs are deterministic for the same finding/occurrence identity. The adapter preserves finding-group IDs and does not treat repeated scanner output as independent proof. Current scanner occurrence data does not expose a rule version or independently re-read the source file, so the adapter records a null rule version and `validation.state=unvalidated` rather than overstating verification. The export requires the optional `contracts` extra (`pip install 'mizan-engine[contracts]'`).

Contract tests cover adapter output as well as valid samples and negative cases for contradictory clean/incomplete states, read-only execution claims, duplicate IDs, unsafe paths, invalid line ranges, missing provenance fields, and unknown payload fields. A schema contract passing does not prove the underlying evidence is true; it proves only that serialized records conform to the declared shape.


## Coverage and risk model — P1 foundation

Each coverage dimension carries an explicit numerator, denominator, unit, status,
and reason. A missing denominator is `unknown`, not zero; an explicitly empty
eligible population is `not_applicable`, not 100% coverage. Scanner-section
coverage is measured against MAGED's declared required sections. File,
language, and live rule coverage remain unknown until producer-native inventory
counters are exposed. The 29-rule accuracy fixture corpus remains a separate
measurement and is not used as a live scan denominator.

Each finding preserves scanner-reported severity separately from confidence,
reachability, and impact. Until independent calibration/evidence exists,
confidence and impact remain unknown, priority is `not_assessed`, and no
composite numeric risk score is emitted. A static source-to-sink observation
is labeled `static-candidate`; it is not upgraded to runtime reachability.


### Source-file and language denominators

The analyzer reports the eligible source files it enumerates from its declared
extension set and the subset whose content was read successfully. Language
coverage uses only languages present in that eligible source inventory; a
language counts as analyzed only when all its eligible files were readable.
These counters describe source-analyzer input coverage, not every repository
file and not complete semantic support for each language. If the repository
file collection is truncated or contains unreadable directories, MAGED
withholds these denominators and reports them as `unknown`. Live rule
coverage remains `unknown` until the rule engine publishes per-rule
eligibility and execution states.
