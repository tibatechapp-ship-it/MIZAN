from lxml import etree

for _, element in etree.iterparse(source, no_network=False):
    pass
