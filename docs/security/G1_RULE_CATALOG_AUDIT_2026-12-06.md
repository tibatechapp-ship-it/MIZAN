# G1 Rule Catalog & Routing Audit

**Date:** 2026-12-06  
**Reviewed baseline:** `main@a634d46f2a859657b6e68fcc91fcadb83ebb501f`  
**Implementation branch:** `fix/g1-catalog-routing-and-reference-closure`

## Executive result

The canonical rule catalog already exists in main. Rebuilding a second registry or blindly merging the older registry PRs would duplicate or distort the current architecture.

The live review found one remaining integration defect: the unified plugin scanner filtered findings exclusively by `plugin.rules`. The canonical catalog deliberately classifies 32 source rules as `plugin:security` and two additional source rules as dedicated AST emitters. Those two are registered in the catalog but were dropped from the unified `scan_repository(category="security")` output.

This branch closes that routing gap without misclassifying the two AST emitters as plugin rules.

## 1. Existing canonical catalog

`src/mizan/rule_catalog.py` defines:

| Surface | Count | Semantics |
|---|---:|---|
| Canonical source-security rule IDs | 34 | All source analyzer security identities |
| Plugin-owned security rules | 32 | Emitted through the security plugin |
| Dedicated AST emitters | 2 | `ai-dangerous-deserialization` and `unauthorized-object-access-candidate` |
| CI scanner signals | 7 | Scanner findings |
| Repository health checks | 10 | Posture checks, not code findings |
| Dependency inventory signals | 5 | Manifest/lockfile inventory findings |

The catalog also records emitter, implementation path, test paths, family, and measurement scope. It intentionally does not fabricate severity, confidence, or execution denominators.

## 2. Defect and correction

### Before

`src/mizan/scanner.py` built the unified result by selecting only findings whose rule ID appeared in the selected plugin's `plugin.rules`. The two dedicated AST emitters were outside the 32 plugin-owned rules, so their findings were silently omitted from the unified security result even though they were present in the analyzer and canonical catalog.

### This branch

- Keeps the plugin's 32-rule ownership unchanged.
- Selects the two non-plugin source-security IDs from the canonical catalog as a distinct `analyzer_findings` section.
- Includes those findings in the unified `findings` list for `all` and `security` scans.
- Excludes them from `quality` scans.
- Adds positive routing tests for both findings and a category-boundary negative test.
- Makes ATT&CK and ATLAS reference coverage use all 34 canonical source-security IDs. The reported `registry_gap` becomes empty when every canonical ID has a mapping; the two AST emitters remain explicitly identified as non-plugin emitters.

This preserves semantic ownership rather than inflating the plugin registry to hide a routing defect.

## 3. Earlier PR review

### PR #49 — rule inventory and registry closure

The PR is still open/Draft, but its head is 85 commits behind current main and its branch is diverged. Its approach adds the two AST-emitted IDs directly to the plugin rule tuple. Current main has since introduced the canonical catalog and intentionally represents those IDs with emitters `analyzer:AST` and `authorization:AST`. The PR's exact-head CI success does not establish compatibility with current main. Do not merge it as-is.

### PR #43 — Python AST rule registry wave 1

The PR targets the historical `security/result-contract-and-secret-hygiene` branch, not main. Its branch is substantially diverged from current main, and no workflow run was found for its recorded head during this review. Its conservative denominator design remains useful as a design reference, but its code must not be merged without a fresh port and revalidation against current contracts.

## 4. Verification required on this branch

- [ ] MIZAN CI succeeds on the exact PR head.
- [ ] MIZAN Security Scan succeeds on the exact PR head.
- [ ] MIZAN Automated Scan succeeds on the exact PR head.
- [ ] The two AST findings appear in `security` and `all` results.
- [ ] The two AST findings do not appear in `quality` results.
- [ ] ATT&CK and ATLAS mapping surfaces report no catalog registry gap.
- [ ] Existing read-only contract remains `execution_performed: false`.
- [ ] Human review confirms output compatibility and no unintended severity or detection changes.

## 5. Explicit limits

This closes the catalog-to-unified-scan routing gap for the two registered AST emitters. It does not prove semantic correctness of those detections, increase language coverage, establish measured execution denominators, or prove runtime reachability. Rule-level positive/negative tests and independent benchmark truth sets remain required.
