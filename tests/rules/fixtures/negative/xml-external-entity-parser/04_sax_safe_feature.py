import xml.sax

parser = xml.sax.make_parser()
parser.setFeature(xml.sax.handler.feature_external_ges, False)
