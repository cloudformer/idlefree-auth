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

## Where sign-in sits: the access layers

Every IdleFree app behind a Lambda Function URL is reached through the same layers, outside in:

| Layer | Switch | Values | Notes |
|---|---|---|---|
| 0 Gate | `function_url` | `true` / `false` | `false`: no URL, nothing below applies |
| 1 Network door | `function_url_auth` | `NONE` / `AWS_IAM` | Checked by AWS before any code runs; one value per URL |
| 2 Sign-in (this package) | `CLOUDFLARE_AUTH`, `HTTP_AUTH` | Cloudflare Access (SSO emails, service token), HTTP Basic | Methods add up: the first one that accepts the request wins |
| 3 App permissions | the app's own | e.g. Vault tokens | Decides what a signed-in caller may read |

Layers 1 and 2 are separate switches, and only some combinations let anyone in:

| `function_url_auth` | Cloudflare Access | Who gets in |
|---|---|---|
| `NONE` | on | People (SSO) and programs (service token), all through Cloudflare |
| `AWS_IAM` | off | Only AWS callers that sign with SigV4, then the app's own tokens; no browser, no CLI |
| `AWS_IAM` | on | Nobody: Cloudflare cannot sign, and a signed caller has no Cloudflare JWT |
| `NONE` | off | Anyone who passes the remaining method (HTTP Basic, or the app's own tokens) |

So `AWS_IAM` and Cloudflare Access exclude each other. Inside Cloudflare Access, SSO and the service token work side
by side: people use SSO, programs send `CF-Access-Client-Id` / `CF-Access-Client-Secret`.

One known limit: turning a service token off needs its policy removed from the Access application first, otherwise
Cloudflare answers 409.

## License

MIT
