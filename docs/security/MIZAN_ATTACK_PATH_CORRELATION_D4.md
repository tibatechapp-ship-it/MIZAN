# D4 — Attack Path Correlation v1

The correlator performs bounded breadth-first traversal over explicitly
evidenced, directed static dataflow relations. Source and sink anchors must be
provided by upstream analyzers with evidence IDs. Only argument/parameter,
parameter/return, return/callsite, and declared taint-flow relations are
eligible.

The correlator rejects missing evidence, runtime attestations, and unrelated
control-flow/call edges. It enforces depth/path caps and reports when a cap is
reached. A returned path is a static candidate only; reachability and
exploitability remain not assessed. No source/sink role is inferred from a
node label.


## Unified graph integration

The unified intelligence graph materializes each correlated path as an
`attack_path_candidate` node with explicit source/sink anchor edges and
`supported_by` edges to existing evidence records. This is a derived view
over indexed evidence only; it does not add evidence or upgrade a static
candidate to runtime proof.
