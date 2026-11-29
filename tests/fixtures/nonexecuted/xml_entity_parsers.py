"""Wave 7.4-completion fixture: stdlib XML external-entity parsers
(NEVER executed).

Read-only corpus entry: the analyzer PARSES this file, it must never
RUN. The __main__ guard below raises SystemExit by construction — any
test that imports or executes this module fails loudly, proving the
non-execution invariant.

Positive sites (the xml-external-entity-parser rule, wave 7.4
completion): xml.sax / xml.dom.minidom / xml.dom.pulldom resolve
external entities by default — XXE exposure for untrusted XML (the
deferred Bandit B316-B319 family, adopted after the 7.4 probe measured
the corpus first).

Documented negatives (must stay silent, measured in
tests/test_nonexecuted_fixtures.py):
  - defusedxml.sax.parse: the documented safe library
  - xml.etree.ElementTree.parse: stdlib ET does not fetch external
    entities by default (documented boundary)
  - make_parser + setFeature(feature_external_ges, False): the safe
    configuration — make_parser is deliberately out of scope
"""
import xml.dom.minidom as minidom
import xml.dom.pulldom
import xml.etree.ElementTree as ET
import xml.sax
import defusedxml.sax


def load_feed(raw):
    return xml.sax.parseString(raw)  # site 1


def load_dom_alias(body):
    return minidom.parseString(body)  # site 2


def load_opf(stream):
    return xml.dom.pulldom.parse(stream)  # site 3


def safe_defused(raw):
    return defusedxml.sax.parse(raw)  # negative: safe library


def safe_elementtree(path):
    return ET.parse(path)  # negative: documented ET boundary


def safe_sax_configured():
    parser = xml.sax.make_parser()  # negative: construction only
    parser.setFeature(xml.sax.handler.feature_external_ges, False)
    return parser


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(
        "non-executed fixture: this corpus is parsed by the analyzer, "
        "never run (wave 7-B doctrine)")
