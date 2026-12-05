# Project Threat Model — MIZAN v1

MIZAN now supports an editable, repository-local threat-model artifact. The
purpose is to make system context explicit before interpreting findings:
who can reach a component, what data or authority crosses a boundary, what
asset is protected, and which invariant must remain true.

This is an implementation of the useful public workflow pattern of
repository-specific threat models and scenario-led investigation. It is not
a reproduction of proprietary model internals or a claim that MIZAN performs
automated threat-model generation.

## Commands

Create an empty scaffold:

```bash
mizan threat-model init .
```

The default output is `.mizan/threat-model.json`. Use `--output PATH` to
choose another path. Initialization refuses to overwrite an existing file.
The scaffold intentionally contains empty lists: it does not guess actors,
assets, routes, trust boundaries, deployment facts, or mitigations.

Validate an edited model:

```bash
mizan threat-model validate .mizan/threat-model.json
```

Invalid or unreadable documents fail closed. Validation is local and offline.

## Model structure

| Field | What belongs here |
|---|---|
| `actors` | External users, service identities, operators, workers, and their starting authority |
| `assets` | Sensitive data, credentials, privileged operations, and protected state |
| `entry_points` | Actual routes, handlers, queues, file imports, CLI/API surfaces, and event consumers |
| `trust_boundaries` | Where identity, data, or authority crosses a component or privilege boundary |
| `security_objectives` | Enforceable invariants such as tenant isolation or approval-before-write |
| `scenarios` | Threat hypotheses linked to a declared entry point and asset |
| `assumptions` | Deployment or operational facts not established by source alone |
| `out_of_scope` | Explicitly excluded components and reasons |

Each repository-specific fact accepts source evidence anchors with a safe
relative path, optional symbol, and line range. Scenario states are
`hypothesis`, `validated`, `rejected`, or `inconclusive`. A scenario is
not a finding merely because it exists in the model.

## Scan integration

A normal local `mizan scan` discovers this file automatically when present.
The report includes `threat_model_context`:

- `not_present`: no model was supplied; MIZAN does not infer one.
- `loaded`: the document passed local validation and its scenario anchors
  were checked against finding source locations.
- `invalid`: the model could not be trusted; the scan reports the validation
  error and exits as incomplete (exit code 2), rather than treating it as
  absent or valid.

A link is emitted only for an exact repository-relative source-file overlap
and, when the model supplies a line range and the finding has a line, a line
inside that range. The relation is explicitly
`source_anchor_overlap`; it is context, not a call-chain edge, reachability
proof, runtime confirmation, or vulnerability verdict. Rejected scenarios
are not linked. Findings and their severities are not changed by the model.

## Investigation rules

1. Start from an actual entry point and follow callers and effective behavior
   toward a sensitive consumer. Do not infer exposure from names or keywords.
2. State the attacker's starting capabilities, controlled input/state,
   protected asset, expected control, invariant, and capability gained if
   the control fails.
3. Record counterevidence and unknown prerequisites. A missing deployment
   fact remains unknown; it is not silently assumed true or false.
4. Distinguish production code from tests, examples, build/release workflows,
   and privileged administration paths.
5. Static source evidence can support a finding when it establishes the
   violated property. Do not label a static call path as runtime reproduction.
6. Runtime validation is a separate future workflow and must use an
   explicitly authorized, disposable, isolated environment. Ordinary MIZAN
   scans remain read-only and do not execute repository code.
7. Fixes remain proposals; human approval is required before any change is
   transferred or merged.

## Current boundary

Implemented now: v1 document contract, empty scaffold creation, local
validation, path-traversal checks for evidence anchors, duplicate-ID checks,
scenario references to declared entry points/assets, and CLI commands.

Not implemented by this slice: automatic threat-model inference, attack-path
ranking, persistent finding memory, autonomous multi-pass investigation,
or dynamic exploit reproduction. Those require separate evidence and safety
gates; they must not be implied by this artifact format.
