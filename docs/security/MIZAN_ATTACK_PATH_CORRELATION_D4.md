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

`build_intelligence_graph` invokes the graph adapter after the source,
sink, relation, and evidence nodes have been assembled. Each correlated path
is materialized as an `attack_path_candidate` node with explicit source/sink
anchor edges and `supported_by` edges to its existing evidence records. This is
a derived graph view over already indexed evidence; it does not add new
evidence, infer missing anchors, or upgrade static candidates to runtime proof.
