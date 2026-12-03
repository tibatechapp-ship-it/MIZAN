from jwt import decode as jwt_decode

claims = jwt_decode(token, key, options={"verify_signature": False})
