# JavaScript module suffix discovery alignment

Reviewed against main `c56d41bedf9fdb861ba1aa64d2dd66585c6d9ed6`.

The custom-rule language contract already lists `.mjs` and `.cjs` as
JavaScript suffixes, and its generic-language contract says it matches every
scannable source extension. The production analyzer's file-discovery set
omitted those two suffixes. As a result, valid generic or JS custom rules
could not see JavaScript module files with these extensions in repository
scans.

This patch adds `.mjs` and `.cjs` to the analyzer's source discovery set
and adds one regression test proving that a generic custom rule reaches both
file types.

This does not add a JavaScript parser or semantic JavaScript analysis.
The existing non-Python line-oriented checks and custom regex rules remain
limited pattern checks. No new runtime dependency is introduced.

Validation is pending exact-head CI. The README discovered-test count is
updated from 1,172 to 1,173 for the new test.
