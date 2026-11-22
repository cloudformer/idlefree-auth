"""idlefree-auth — the IdleFree series' sign-in, one shared copy.

Two methods, each on or off (environment variables); a request passes when any method that is on accepts it.
    HTTP_AUTH=1        HTTP Basic (USER_NAME / PASSWORD). Identity = the user name.
    CLOUDFLARE_AUTH=1  Cloudflare Access: the Cf-Access-Jwt-Assertion header Cloudflare adds in front of the URL,
                       an RS256 JWT checked against the team's public keys (CLOUDFLARE_TEAM), its aud
                       (CLOUDFLARE_AUD), issuer and expiry. Identity = the email in it.

A Lambda uses it like this (fail closed — a sign-in that cannot work leaves nothing open):

    import idlefree_auth as auth
    p = auth.problem()
    if p:
        return _json(503, {"error": p})
    who = auth.identity(event)                 # (identity, method) or None
    if who is None and not auth.HTTP_AUTH:     # Cloudflare alone: nothing is served without its JWT, the page too
        return _json(401, {"error": "sign in through Cloudflare Access", "http_auth": False})
    # ... serve public paths (the page) ...
    if who is None:
        return _json(401, {"error": "bad credentials", "http_auth": True})
    event["identity"], event["auth_method"] = who

Standard library only (no dependencies). KeePass-grade projects that want sign-in fully self-contained keep their
own copy instead of importing this.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import time
import urllib.request

__version__ = "0.1.0"

HTTP_AUTH = os.environ.get("HTTP_AUTH", "1") == "1"
USER = os.environ.get("USER_NAME", "")
PASSWORD = os.environ.get("PASSWORD", "")
CLOUDFLARE_AUTH = os.environ.get("CLOUDFLARE_AUTH", "0") == "1"
CLOUDFLARE_TEAM = os.environ.get("CLOUDFLARE_TEAM", "")   # <team>.cloudflareaccess.com
CLOUDFLARE_AUD = os.environ.get("CLOUDFLARE_AUD", "")     # the Access application's AUD tag


def problem():
    """Why this deployment's sign-in settings cannot work, or None. Checked on every request: fail closed."""
    if not HTTP_AUTH and not CLOUDFLARE_AUTH:
        return "no sign-in method is on: turn on http_auth or cloudflare_auth"
    if HTTP_AUTH and not (USER and PASSWORD):
        return "http_auth is on without a username and password"
    if CLOUDFLARE_AUTH and not (re.fullmatch(r"[a-z0-9-]+", CLOUDFLARE_TEAM) and CLOUDFLARE_AUD):
        return "cloudflare_auth is on without a team and aud"
    return None


def _authed(event):
    """HTTP Basic, constant-time compare."""
    auth = (event.get("headers") or {}).get("authorization", "")
    if not auth.lower().startswith("basic "):
        return False
    try:
        user, _, password = base64.b64decode(auth.split(None, 1)[1]).decode().partition(":")
    except Exception:
        return False
    return hmac.compare_digest(user.encode(), USER.encode()) & hmac.compare_digest(password.encode(), PASSWORD.encode())


def _b64url(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


_CF_KEYS = {}        # kid -> (n, e): the team's RSA public keys, kept while the Lambda is warm
_CF_FETCHED = [0.0]  # when they were last fetched


def _cf_keys(kid):
    """The team's key for kid; an unknown kid fetches the keys again (Cloudflare rotates them), at most once a minute."""
    if kid not in _CF_KEYS and time.time() - _CF_FETCHED[0] > 60:
        _CF_FETCHED[0] = time.time()
        url = f"https://{CLOUDFLARE_TEAM}.cloudflareaccess.com/cdn-cgi/access/certs"
        with urllib.request.urlopen(url, timeout=5) as r:
            keys = json.load(r)["keys"]
        _CF_KEYS.clear()
        _CF_KEYS.update({k["kid"]: (int.from_bytes(_b64url(k["n"]), "big"), int.from_bytes(_b64url(k["e"]), "big"))
                         for k in keys if k.get("kty") == "RSA"})
    return _CF_KEYS.get(kid)


_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def _rs256_ok(key, signed, sig):
    """RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 8.2.2): the signature, raised to e mod n, must be exactly the
    padded digest of what was signed."""
    n, e = key
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(sig, "big")
    if len(sig) != k or s >= n:
        return False
    t = _SHA256_DIGEST_INFO + hashlib.sha256(signed).digest()
    return hmac.compare_digest(pow(s, e, n).to_bytes(k, "big"), b"\x00\x01" + b"\xff" * (k - 3 - len(t)) + b"\x00" + t)


def _cloudflare(event):
    """The email in a valid Cloudflare Access JWT, or None."""
    token = (event.get("headers") or {}).get("cf-access-jwt-assertion", "")
    try:
        head64, claims64, sig64 = token.split(".")
        head, claims = json.loads(_b64url(head64)), json.loads(_b64url(claims64))
        key = head.get("alg") == "RS256" and _cf_keys(head.get("kid"))
        if not key or not _rs256_ok(key, f"{head64}.{claims64}".encode(), _b64url(sig64)):
            return None
    except (ValueError, KeyError, TypeError, AttributeError, OSError) as e:
        if isinstance(e, OSError):
            print(json.dumps({"event": "cloudflare_keys_unavailable", "error": str(e)}))
        return None
    aud = claims.get("aud")
    now = time.time()
    if (CLOUDFLARE_AUD not in (aud if isinstance(aud, list) else [aud])
            or claims.get("iss") != f"https://{CLOUDFLARE_TEAM}.cloudflareaccess.com"
            or not isinstance(claims.get("exp"), (int, float)) or claims["exp"] <= now
            or (isinstance(claims.get("nbf"), (int, float)) and claims["nbf"] > now + 60)):
        return None
    return str(claims.get("email") or claims.get("common_name") or claims.get("sub") or "cloudflare")


def identity(event):
    """(who, method) for the first method that is on and accepts the request, or None. 'who' is the Basic user or
    the Cloudflare email; 'method' is "http" or "cloudflare"."""
    if CLOUDFLARE_AUTH:
        who = _cloudflare(event)
        if who:
            return who, "cloudflare"
    if HTTP_AUTH and _authed(event):
        return USER, "http"
    return None
