# Architecture

```mermaid
flowchart LR
  Client["API client"] -->|"client credentials"| Mint["token-mint"]
  Mint -->|"JWT access token"| Client
  Client -->|"Bearer token"| API["resource API"]
  API -->|"JWKS"| Mint
  Operator["operator"] -->|"loopback admin API"| Mint
```

## Trust boundaries

1. Unauthenticated clients reach the token, introspection, and revocation endpoints. Those endpoints require confidential client authentication.
2. Resource servers trust a configured issuer, audience, and JWKS URL. They pin `ES256` or `RS256` and reject `none` and HMAC.
3. Signing keys and the revocation list live under `data_dir` with restrictive file modes.
4. The admin API is a separate listener, loopback by default, and bearer-token protected.

## Request path

1. Client authenticates with `client_secret_basic`, `client_secret_post`, or `private_key_jwt`.
2. Access policies decide the granted scopes. Requested scopes outside the matching rule return `invalid_scope`.
3. The mint signs an RFC 9068 JWT with the active key for that authorization server.
4. The resource API verifies the JWT offline and checks route scopes.

See [plan.md](plan.md) for the threat model and deferred DPoP work.
