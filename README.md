# idlefree-auth

**The [IdleFree](https://cloudformer.github.io/) series' sign-in, one shared copy.** HTTP Basic and Cloudflare Access
(RS256 JWT verified against the team's keys, aud, issuer and expiry), standard library only.

```python
import idlefree_auth as auth

p = auth.problem()                       # why sign-in can't work, or None (fail closed)
if p:
    return _json(503, {"error": p})
who = auth.identity(event)               # (identity, method) or None
```

Reads `HTTP_AUTH`, `USER_NAME`, `PASSWORD`, `CLOUDFLARE_AUTH`, `CLOUDFLARE_TEAM`, `CLOUDFLARE_AUD` from the
environment. Used by lambdazap, lambdakali and other IdleFree apps; security-sensitive apps that want sign-in fully
self-contained keep their own copy instead.

## License

MIT
