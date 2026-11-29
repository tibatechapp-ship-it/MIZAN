import xml.sax as sax

parser = sax.make_parser()
parser.setFeature(sax.handler.feature_external_ges, False)
