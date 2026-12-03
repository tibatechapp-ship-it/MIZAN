def decode(token, key, options=None):
    return {"sub": "user"}

claims = decode(token, key, options={"verify_signature": False})
