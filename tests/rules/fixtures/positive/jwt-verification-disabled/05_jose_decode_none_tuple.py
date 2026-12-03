from jose.jwt import decode as decode_jwt

claims = decode_jwt(token, key, algorithms=("none",))
