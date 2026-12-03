import jwt

token = jwt.encode(claims, key, options={"verify_signature": False})
