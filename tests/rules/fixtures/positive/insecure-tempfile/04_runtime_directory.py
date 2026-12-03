import tempfile

runtime_dir = get_runtime_directory()
path = tempfile.mktemp(dir=runtime_dir)
