# Architecture

```mermaid
flowchart LR
  Client["API client"] -->|"client credentials"| Mint["token-mint"]
  Mint -->|"JWT with scope and optional roles"| Client
  Client -->|"Bearer or DPoP"| API["store API"]
  API -->|"JWKS"| Mint
  Client -->|"RFC 9728 metadata"| API
  Operator["operator"] -->|"loopback admin"| Mint
```

Clients hit token, introspection, and revocation only after confidential client authentication (`client_secret_basic`, `client_secret_post`, or `private_key_jwt`). Resource servers trust a configured issuer, audience, and JWKS URL, pin `ES256` or `RS256`, and require `typ=at+jwt`. The sample store API publishes RFC 9728 protected resource metadata.

Keys and the revocation list live under `data_dir`. The admin API is a separate listener.

Token request:

1. Authenticate the client.
2. If the client has roles, grant the union of those roles' scopes. Otherwise apply access policies. A scope the grant does not allow is `invalid_scope`.
3. Sign an RFC 9068 JWT with that server's active key. Role-assigned clients also get a `roles` claim. A DPoP proof binds the token with `cnf.jkt`.
4. The store API verifies the JWT, checks route scopes, and applies role checks for admin-only actions. DPoP-bound tokens also need a matching proof, `ath`, and nonce.

Roles are for assignment. Scopes are for least-privilege enforcement at the API.

Threat model: [plan.md](plan.md).
