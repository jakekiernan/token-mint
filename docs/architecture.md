# Architecture

```mermaid
flowchart LR
  Client["API client"] -->|"client credentials"| Mint["token-mint"]
  Mint -->|"JWT"| Client
  Client -->|"Bearer"| API["resource API"]
  API -->|"JWKS"| Mint
  Operator["operator"] -->|"loopback admin"| Mint
```

Clients hit token, introspection, and revocation only after confidential client authentication. Resource servers trust a configured issuer, audience, and JWKS URL, and they pin `ES256` or `RS256`.

Keys and the revocation list live under `data_dir`. The admin API is a separate listener.

Token request:

1. Authenticate the client.
2. Apply access policies. A scope the matching rule does not allow is `invalid_scope`.
3. Sign an RFC 9068 JWT with that server's active key.
4. The resource API verifies the JWT and checks route scopes.

Threat model and DPoP deferral: [plan.md](plan.md).
