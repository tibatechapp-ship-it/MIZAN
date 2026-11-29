"""Wave 7.4-completion fixture: lxml parser dangerous settings (NEVER
executed).

Read-only corpus entry: the analyzer PARSES this file, it must never
RUN. The __main__ guard below raises SystemExit by construction — any
test that imports or executes this module fails loudly, proving the
non-execution invariant.

Positive sites (the xml-parser-dangerous-settings rule, wave 7.4
completion): lxml's documented defaults are resolve_entities='internal'
(moved from True) and no_network=True — an explicit resolve_entities=
True or no_network=False opts back INTO external entity resolution and
network DTD fetch (XXE/SSRF exposure for untrusted XML).

Documented negatives (must stay silent, measured in
tests/test_nonexecuted_fixtures.py):
  - defaults(): no kwargs — the safe documented defaults
  - explicitly_safe(): resolve_entities=False + no_network=True (the
    measured safe pattern in the frozen corpus)
  - huge_tree=True: the measured NON-publication — 2 legitimate
    benchmark/test uses on the frozen quintet; recorded taint-gap
    (ROADMAP 7.4), must never fire
"""
from lxml import etree


def dangerous_resolve(source):
    parser = etree.XMLParser(resolve_entities=True)  # site 1
    return etree.parse(source, parser)


def dangerous_network(source):
    for _, element in etree.iterparse(source, no_network=False):  # site 2
        yield element


def defaults():
    return etree.XMLParser()  # negative: safe defaults


def explicitly_safe(source):
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.parse(source, parser)  # negative: measured safe pattern


def huge_tree_recorded_gap(source):
    parser = etree.XMLParser(huge_tree=True)
    return etree.parse(source, parser)  # negative: non-publication


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(
        "non-executed fixture: this corpus is parsed by the analyzer, "
        "never run (wave 7-B doctrine)")
