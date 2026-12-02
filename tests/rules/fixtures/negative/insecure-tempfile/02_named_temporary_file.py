import tempfile

with tempfile.NamedTemporaryFile() as handle:
    path = handle.name
