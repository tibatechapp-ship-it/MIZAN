from lxml import etree

# huge_tree=True is the measured non-publication (2 legitimate uses on
# the frozen quintet) — NOT flagged, recorded taint-gap (ROADMAP 7.4).
parser = etree.XMLParser(huge_tree=True)
