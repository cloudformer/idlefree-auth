"""idlefree-auth: HTTP Basic + the sign-in gate. The Cloudflare RS256 path is exercised with a generated key."""
import base64
import importlib
import json
import os

import pytest


def load(**env):
    """Import idlefree_auth with a given environment (it reads env at import)."""
    for k in ("HTTP_AUTH", "USER_NAME", "PASSWORD", "CLOUDFLARE_AUTH", "CLOUDFLARE_TEAM", "CLOUDFLARE_AUD"):
        os.environ.pop(k, None)
    os.environ.update({k: v for k, v in env.items()})
    import idlefree_auth
    return importlib.reload(idlefree_auth)


def basic(user, password):
    return {"headers": {"authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}}


def test_problem_flags_misconfiguration():
    assert load(HTTP_AUTH="0", CLOUDFLARE_AUTH="0").problem()
    assert load(HTTP_AUTH="1", USER_NAME="", PASSWORD="").problem()
    assert load(CLOUDFLARE_AUTH="1", HTTP_AUTH="0", CLOUDFLARE_TEAM="", CLOUDFLARE_AUD="").problem()
    assert load(HTTP_AUTH="1", USER_NAME="admin", PASSWORD="pw").problem() is None


def test_http_basic():
    a = load(HTTP_AUTH="1", USER_NAME="admin", PASSWORD="s3cret")
    assert a.identity(basic("admin", "s3cret")) == ("admin", "http")
    assert a.identity(basic("admin", "wrong")) is None
    assert a.identity(basic("other", "s3cret")) is None
    assert a.identity({"headers": {}}) is None


def test_cloudflare_alone_refuses_basic():
    a = load(HTTP_AUTH="0", CLOUDFLARE_AUTH="1", CLOUDFLARE_TEAM="myteam", CLOUDFLARE_AUD="aud")
    assert a.identity(basic("admin", "s3cret")) is None   # no JWT -> not signed in


def test_cloudflare_jwt_roundtrip():
    rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa", reason="cryptography not installed")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()

    a = load(HTTP_AUTH="0", CLOUDFLARE_AUTH="1", CLOUDFLARE_TEAM="myteam", CLOUDFLARE_AUD="my-aud")
    a._CF_KEYS.clear()
    a._CF_KEYS["kid1"] = (nums.n, nums.e)
    a._CF_FETCHED[0] = 9e18   # don't refetch over the network

    def b64(d):
        return base64.urlsafe_b64encode(d).decode().rstrip("=")

    head = b64(json.dumps({"alg": "RS256", "kid": "kid1"}).encode())
    claims = b64(json.dumps({"aud": "my-aud", "iss": "https://myteam.cloudflareaccess.com",
                             "exp": 9999999999, "email": "frank@example.com"}).encode())
    sig = key.sign(f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
    token = f"{head}.{claims}.{b64(sig)}"
    assert a.identity({"headers": {"cf-access-jwt-assertion": token}}) == ("frank@example.com", "cloudflare")

    bad = f"{head}.{claims}.{b64(b'0' * 256)}"   # wrong signature
    assert a.identity({"headers": {"cf-access-jwt-assertion": bad}}) is None
