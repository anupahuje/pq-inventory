import jwt


def issue(claims, key):
    return jwt.encode(claims, key, algorithm="RS256")


def verify(token, key):
    return jwt.decode(token, key, algorithms=["ES256"])


def internal(claims, secret):
    # Symmetric: out of scope, must not be reported.
    return jwt.encode(claims, secret, algorithm="HS256")
