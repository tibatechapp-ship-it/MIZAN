# Built-in Rule Inventory and Registry Closure

Reviewed against \`main\` at \`c56d41bedf9fdb861ba1aa64d2dd66585c6d9ed6\`
on 2026-12-03. This is a source-code inventory, not a claim that every
rule has identical coverage across every language.

## Executive inventory

- The unified plugin registry originally contained 32 security rule IDs and
  3 quality rule IDs.
- The analyzer emitted two additional Python AST findings that were absent
  from the plugin registry: \`ai-dangerous-deserialization\` and
  \`unauthorized-object-access-candidate\`.
- \`scan_repository()\` filters analyzer findings through registered plugin
  rule IDs. Consequently, those two findings could be produced by the
  analyzer and its direct tests, but were discarded by the unified
  \`mizan scan --category security\` path.
- This change registers both existing rules; it does not create new
  detection logic. The security registry becomes 34 rules; quality remains
  3. Total registered built-in IDs: 37.
- Dependency findings are emitted by a separate dependency scanner and are
  not members of the security/quality plugin registry.

## Security plugin — 34 registered rule IDs after this change

| Rule ID | Detection family | Implementation surface |
|---|---|---|
| \`dynamic-execution\` | eval/exec | Python AST + non-Python line pattern |
| \`process-execution\` | OS process launch | Python AST |
| \`shell-true\` | subprocess shell=True | Python AST |
| \`hardcoded-secret-candidate\` | credential-like literal candidates | line-pattern scan across discovered source languages |
| \`unsafe-deserialization\` | pickle/marshal-style deserialization | Python AST |
| \`yaml-unsafe-load\` | unsafe YAML loader | Python AST |
| \`sql-injection\` | interpolated SQL | Python AST |
| \`path-traversal\` | user-controlled filesystem path | Python AST + local taint |
| \`weak-crypto\` | weak hash use | Python AST |
| \`tls-verification-disabled\` | verify=False | Python AST |
| \`ssl-unverified-context\` | unverified SSL context | Python AST |
| \`request-without-timeout\` | requests call without timeout | Python AST |
| \`torch-unsafe-load\` | unsafe torch.load | Python AST |
| \`hf-trust-remote-code\` | trust_remote_code=True | Python AST |
| \`ai-dangerous-deserialization\` | LangChain dangerous deserialization opt-in | Python AST; newly registered |
| \`jinja2-autoescape-false\` | Jinja2 autoescape=False | Python AST |
| \`django-mark-safe\` | Django mark_safe | Python AST |
| \`tarfile-extractall\` | unsafe archive extraction | Python AST |
| \`hardcoded-tmp-path\` | hard-coded temporary paths | Python AST |
| \`hardcoded-bind-all-interfaces\` | 0.0.0.0 bind literal | Python AST |
| \`flask-debug-enabled\` | Flask debug=True | Python AST |
| \`paramiko-exec-command\` | Paramiko remote command execution | Python AST |
| \`telnetlib-import\` | plaintext Telnet module import | Python AST import visitor |
| \`ftplib-import\` | FTP module import | Python AST import visitor |
| \`ssl-insecure-version\` | obsolete SSL/TLS protocol constants | Python AST attribute visitor |
| \`hf-unpinned-download\` | Hugging Face download without pinned revision | Python AST |
| \`weak-crypto-key-size\` | undersized crypto keys | Python AST |
| \`bidi-override-chars\` | Trojan Source bidi controls | line-pattern scan across discovered source languages |
| \`xml-external-entity-parser\` | selected XML parser configurations | Python AST |
| \`xml-parser-dangerous-settings\` | explicit dangerous lxml settings | Python AST |
| \`untrusted-proxy-header-trust\` | selected proxy-routing headers | Python AST |
| \`request-to-sql\` | request data to SQL sink | Python AST + intra-file taint |
| \`input-to-subprocess\` | input/sys.argv to process sink | Python AST + intra-file taint |
| \`unauthorized-object-access-candidate\` | possible object-level authorization gap | Python AST route/function analysis; newly registered candidate |

The candidate authorization rule is medium severity and asks for manual
verification; it does not assert that an authorization bypass is proven.
The ATT&CK and ATLAS reference surfaces also retain these two IDs as
historical analyzer-emitted extras for mapping coverage, but now report
an empty live plugin-registry gap.

## Quality plugin — 3 registered rule IDs

- \`todo\`: unresolved development markers.
- \`python-syntax-error\`: Python source parse failure.
- \`file-read-error\`: source file could not be read.

## Separate dependency-scanning findings

\`src/mizan/dependency_scanner.py\` emits these deterministic inventory /
manifest findings outside the code-scanner plugin registry:

- \`manifest-lockfile-missing\`
- \`manifest-lockfile-ambiguous\`
- \`manifest-lockfile-conflict\`
- \`manifest-too-large\`
- \`invalid-dependency-manifest\`

When OSV verification returns vulnerability records, the rule identifier is
formed dynamically as \`osv-<advisory-id>\`. This is a separate dependency
verification surface, not an AST code rule.

## Language coverage — what the code actually does

### File discovery

The production analyzer's \`SOURCE_EXTENSIONS\` currently discovers:

- Python: \`.py\`
- JavaScript: \`.js\`, \`.jsx\`
- TypeScript: \`.ts\`, \`.tsx\`
- Java: \`.java\`
- Go: \`.go\`
- Rust: \`.rs\`
- PHP: \`.php\`
- Ruby: \`.rb\`

### Structural analysis

- Python is the only language using the built-in AST visitor and the
  current source-to-sink taint implementation.
- JavaScript, JSX, TypeScript, TSX, Java, Go, Rust, PHP and Ruby are not
  currently parsed into a production AST by \`analyzer.py\`.
- For non-Python source, the analyzer applies a limited line-oriented set:
  dynamic eval/exec pattern, credential-candidate pattern, TODO markers,
  and bidi-control detection. These are not full language-aware semantic
  security analyses.
- The Tree-sitter spike remains experimental and is not a production
  parser dependency. Its TypeScript compatibility gate was not accepted.
- The separate Semgrep/Bandit bridge is optional tooling; its presence as
  a module is not evidence that it is wired into the default full-scan
  execution path.

### Custom rules

\`.mizan/rules.json\` is empty in the reviewed main tree. It is the
user-defined regex-rule file, not the built-in rule catalogue.

The custom-rule loader accepts language labels for Python, JS, TS, Java,
Go, Rust, PHP and Ruby, plus \`generic\`. Those are regex applicability
labels, not proof of parser or semantic support. Its JS suffix map also
lists \`.mjs\` and \`.cjs\`, while the production analyzer's current
\`SOURCE_EXTENSIONS\` does not discover those suffixes; custom rules therefore
cannot run on those files through the ordinary repository scan until the
discovery contract is reconciled.

## Registry closure change

The scanner's plugin filtering retains only rule IDs declared in
\`src/mizan/plugins.py\`. Before this change, the analyzer's direct rule
logic included \`ai-dangerous-deserialization\` and
\`unauthorized-object-access-candidate\`, but the security plugin omitted
both. The new regression test sends both shapes through
\`scan_repository(..., "security")\` and asserts both findings survive.

No rule logic, severity, message, or source pattern is changed.

## Not included in main

The following remain isolated Draft PR work, not code in the reviewed main
tree:

- PR #46: AI model asset inventory / AI-BOM.
- PR #47: LLM output-to-dangerous-sink taint rule.
- PR #48: provider-neutral language-analysis foundation.

## Next evidence gates

1. Run the complete CI matrix on this branch and confirm the new registry
   regression test passes.
2. Generate a machine-readable registry manifest from the actual plugin and
   analyzer declarations, so future rule additions cannot silently fall out
   of plugin routing.
3. Reconcile discovered suffixes against custom-rule language suffixes.
4. Build per-language positive/negative security corpora before adding
   JS/TS/Go/Java/PHP AST rules.
5. Keep cross-file taint experimental until the independent false-positive
   and recall gates pass.

## Explicit non-claims

This inventory does not establish that MIZAN is a full multi-language
semantic analyzer, that all supported suffixes receive equivalent security
coverage, or that the optional Semgrep/Bandit tools run by default.


## Automated registry-integrity guard

The scanner test suite now parses the production rule-emission surfaces
(`analyzer.py`, `taint.py`, and the explicit authorization rule ID in
`authz.py`) and compares emitted rule identifiers with the built-in
plugin registry. It also rejects duplicate registry identifiers and
unreviewed dynamic rule expressions. The existing protocol-import mapping
is explicitly included.

This is a static source-contract guard: it catches a newly introduced
literal rule ID that is not registered before it can be silently filtered
by the unified scanner. It does not prove every rule's semantic correctness
or runtime reachability; rule-level positive/negative tests remain required.
