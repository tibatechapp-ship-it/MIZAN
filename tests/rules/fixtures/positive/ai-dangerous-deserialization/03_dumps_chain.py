def restore(path):
    return load(path, allow_dangerous_deserialization=True, secrets_from_env=False)
