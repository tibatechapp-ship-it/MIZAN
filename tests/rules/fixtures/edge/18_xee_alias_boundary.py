import xml.dom.minidom as minidom
import xml.sax as sax


def load_config(path):
    # alias-root forms are inside the measured trigger surface:
    # minidom.parseString fires exactly once; the safe defusedxml
    # import below stays silent.
    return minidom.parseString(path)
