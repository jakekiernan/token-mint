# token-mint plan

`token-mint` is a Go authorization server modeled on Okta custom authorization servers. API clients obtain scoped JWT access tokens with the OAuth 2.0 client credentials grant. Protected APIs verify those tokens and enforce scopes locally.

This is the design record. Later changes should not drop a control listed here without saying so.

This revision adds role-based access control and a sample store API on top of the existing scope-only mint. A config with no `roles` key must behave exactly as the first release.

## Goals

- Issue short-lived, audience-restricted access tokens to confidential clients.
- Isolate tenants of trust as authorization servers, each with its own issuer, audience, scopes, signing keys, and access policies.
- Let resource servers verify tokens offline from a published JWKS.
- Keep the service small enough to audit: standard library HTTP, a small JWT stack, file-backed state, no external database.
- Assign clients to roles for administration; derive scopes from those roles; enforce scopes (and, where needed, roles) at the API.

## Non-goals

- End-user login, authorization code, PKCE, refresh tokens, device flow, or OIDC ID tokens.
- A hosted multi-tenant control plane, UI, or organization directory.
- DPoP (RFC 9449). Deferred; see [Deferred work](#deferred-work).
- A general ABAC or policy-expression language.
- Hardware security modules. Private keys live on disk with restrictive permissions; production operators should wrap this with OS or KMS controls.
- Role hierarchy or nested roles. A client may hold several roles; granted scopes are the union.

All demo clients, secrets, and payloads are synthetic.

## Scope

In scope for the first release, still in force:

| Area | Decision |
| --- | --- |
| Grant | Client credentials only (RFC 6749 §4.4) |
| Client authentication | `client_secret_basic`, `client_secret_post`, `private_key_jwt` (RFC 7523) |
| Tokens | JWT access tokens (RFC 9068), default lifetime 5 minutes |
| Signing | ES256 by default; RS256 optional per authorization server |
| Discovery | `/.well-known/oauth-authorization-server` (RFC 8414); sample API `/.well-known/oauth-protected-resource` (RFC 9728) |
| Keys | Per-server JWKS, rotation that retains retired public keys until outstanding tokens expire |
| Lifecycle | Introspection (RFC 7662) and revocation (RFC 7009) |
| Secrets | Client secrets stored as Argon2id hashes |
| Administration | YAML config file plus a localhost admin API |
| Consumers | Reusable Go middleware and a sample resource API |

In scope for this revision:

| Area | Decision |
| --- | --- |
| Roles | First-class config: name plus the scopes that role may receive |
| Assignment | Clients list role names. Unassigned clients stay denied |
| Token | Role-assigned clients get a `roles` claim and the derived `scope` |
| Compatibility | No `roles` in config: policy evaluation, token claims, and demo clients unchanged |
| Sample API | Store API with orders, inventory, refunds, reports, audit log, and admin users |
| Enforcement | Existing JWT middleware, scope checks, and a new role-check middleware |
| Sensitive action | Refund above a configurable amount requires the `admin` role |
| Auditor | `auditor` may read `/v1/reports` and `/v1/audit` only |

## Architecture

```
                  +---------------------------+
  API clients --> | token-mint (cmd/mint)     |
                  |  /oauth2/{as}/v1/token    |
                  |  /oauth2/{as}/v1/keys     |
                  |  /oauth2/{as}/v1/introspect
                  |  /oauth2/{as}/v1/revoke   |
                  |  RFC 8414 metadata        |
                  |  admin API (separate bind)|
                  +-------------+-------------+
                                | JWKS
                                v
                  +---------------------------+
  callers ------> | store API (cmd/resource)  |
                  |  pkg/verify middleware    |
                  |  scope checks per route   |
                  |  role checks where needed |
                  +---------------------------+
```

Process layout:

- `cmd/mint` — authorization server. Loads config, persists signing keys and revocation state under a data directory, serves OAuth endpoints.
- `cmd/resource` — sample store API. Verifies bearer tokens with `pkg/verify`, requires route scopes, and applies role checks for admin-only actions.
- `pkg/verify` — importable verifier and `net/http` middleware. Pins algorithms, checks `iss`, `aud`, `exp`/`nbf`/`iat` with clock skew, evaluates scopes, and evaluates roles.
- `internal/` — config, policy evaluation, key manager, OAuth handlers, store handlers. Not part of the public API.

One mint process can host multiple authorization servers. Each server is addressed as `/oauth2/{server_id}/...`, matching the Okta custom authorization server URL shape. Issuer values are absolute URLs and must match token `iss` exactly.

State:

- **Config** (YAML): servers, scopes, optional roles, clients, policies. Reloaded only on restart.
- **Keys** (data dir, mode `0700`/`0600`): PKCS#8 private keys and JWKS metadata.
- **Revocation list** (data dir): `jti` values retained until the token `exp`.
- **Replay cache** (memory): `private_key_jwt` `jti` values for the assertion lifetime.

No employer names, hostnames, or datasets appear in config or fixtures.

## Authorization model

Each authorization server owns:

- `issuer` — `iss` claim and RFC 8414 `issuer`.
- `audience` — `aud` claim. Resource servers reject tokens minted for a different audience.
- `scopes` — the catalog a client may request.
- `roles` — optional. Each role names a subset of the catalog.
- `access_token_ttl` — default 5m, hard cap 15m.
- `clients` — confidential clients allowed to call this server. A client may list `roles`.
- `policies` — ordered rules that decide which scopes a scope-only client may receive.

### Scope-only path (unchanged)

Used when the client has no roles assigned. This is the only path when the server defines no roles.

1. Authenticate the client. Fail closed with `invalid_client`.
2. Reject unknown grant types with `unsupported_grant_type`.
3. Select policies assigned to this client or to all clients, ordered by priority (lower number wins).
4. Walk rules in order. A rule matches when it includes `client_credentials` and the client is in the policy assignment.
5. The granted scope set is the intersection of (requested scopes or, if omitted, the rule’s scopes) with the rule’s allowed scopes and the server catalog.
6. If the client requested a scope the matching rule does not allow, return `invalid_scope`. Do not silently drop requested scopes.
7. If no rule matches, return `invalid_scope` (or `unauthorized_client` when the client is not assigned to any policy).

### Role path

Used when the client lists one or more roles.

1. Authenticate the client. Fail closed with `invalid_client`.
2. Reject unknown grant types with `unsupported_grant_type`.
3. Resolve each assigned role against the server catalog. Config load already rejects unknown roles and role scopes outside the catalog.
4. Allowed scopes are the union of the assigned roles’ scopes.
5. If the client omitted `scope`, grant the full allowed set. If the client requested scopes, grant them only when they are a subset of the allowed set; otherwise `invalid_scope`.
6. A client with roles does not need a policy assignment. A client with neither roles nor a policy assignment is still `unauthorized_client`.
7. Mint `roles` as the assigned role names and `scope` as the granted scopes.

Roles are for assignment and administration. Scopes remain the least-privilege check at the API. A stolen viewer token cannot call a write route even if the caller knows the admin role exists, because the token’s `scope` does not include the write scope. Role checks are reserved for actions that must not be grantable by scope alone: listing or creating users, and refunds above the configured limit.

If a client lists both roles and a policy assignment, the role path wins. Mixing the two on one client is allowed by the parser and discouraged in the demo config.

## Token format

Access tokens are JWTs conforming to RFC 9068.

JOSE header:

```json
{ "alg": "ES256", "typ": "at+jwt", "kid": "<key-id>" }
```

Claims:

| Claim | Meaning |
| --- | --- |
| `iss` | Authorization server issuer URL |
| `sub` | Client ID (client credentials has no resource owner) |
| `aud` | Authorization server audience |
| `exp` | Expiry, Unix seconds |
| `iat` | Issued-at, Unix seconds |
| `nbf` | Equal to `iat` |
| `jti` | Unique token ID, used for revocation |
| `client_id` | Client ID |
| `scope` | Space-delimited granted scopes |
| `roles` | Assigned role names. Omitted when the client has no roles |

Rules:

- `alg` is never `none` and never an HMAC algorithm. Resource servers pin the expected asymmetric algorithm.
- `typ` must be `at+jwt` (or `application/at+jwt`).
- Lifetime defaults to 300 seconds. Clock skew allowance on verifiers defaults to 60 seconds.
- Tokens are bearer tokens (`token_type: Bearer`). They are not encrypted.
- Verifiers accept tokens with or without `roles`. Scope-only tokens stay valid.
- Resource servers treat `scope` as authoritative for route scopes. They treat `roles` as authoritative for role checks. A client cannot add a role at request time; roles come from server config.

Example payload for a role-assigned client (synthetic):

```json
{
  "iss": "http://127.0.0.1:8080/oauth2/default",
  "sub": "store-viewer",
  "aud": "api://orders",
  "exp": 1767225900,
  "iat": 1767225600,
  "nbf": 1767225600,
  "jti": "b3c1e0d4-6a2f-4c91-9f0a-1d2e3f4a5b6c",
  "client_id": "store-viewer",
  "scope": "orders:read inventory:read refunds:read",
  "roles": ["viewer"]
}
```

Example payload for a scope-only client (unchanged from the first release):

```json
{
  "iss": "http://127.0.0.1:8080/oauth2/default",
  "sub": "orders-reader",
  "aud": "api://orders",
  "exp": 1767225900,
  "iat": 1767225600,
  "nbf": 1767225600,
  "jti": "b3c1e0d4-6a2f-4c91-9f0a-1d2e3f4a5b6c",
  "client_id": "orders-reader",
  "scope": "orders:read"
}
```

## Key management

- Each authorization server has its own signing keys. Compromise of one server’s key does not mint tokens for another issuer.
- Default algorithm is ES256 (P-256). RS256 (2048-bit) is available when a consumer requires RSA.
- `kid` is the RFC 7638 SHA-256 thumbprint of the public JWK.
- JWKS (`GET /oauth2/{as}/v1/keys`) publishes public keys only: `kty`, `kid`, `use=sig`, `alg`, and the public parameters.
- On first start, the mint generates an active signing key if none exists.
- Rotation (`POST` on the admin API): generate a new active key, mark the previous key retired, keep publishing the retired public key until `retired_at + max_ttl + clock_skew`. After that window the retired key is removed from JWKS and deleted from disk.
- Verification accepts any currently published `kid` for that issuer. Signing always uses the active key.
- Private key files are written with mode `0600`. The data directory is `0700`.
- The mint generates signing keys on first start. The committed `testdata` keypair is only for the demo `orders-svc` client.

## Client authentication and secret storage

Supported methods, configured per client:

- `client_secret_basic` — HTTP Basic, preferred.
- `client_secret_post` — `client_id` and `client_secret` in the form body. Accepted, documented as weaker because secrets land in access logs more easily.
- `private_key_jwt` — client assertion JWT signed with a registered public key.

Secret handling:

- Config may include a synthetic plaintext `client_secret` for local demos. The mint hashes it at load with Argon2id and never writes the plaintext back.
- Production-style config uses `client_secret_hash` (encoded Argon2id).
- Verification is constant-time with respect to hash comparison. Unknown client IDs still perform a dummy hash to reduce user-enumeration timing leaks.
- Failed authentication returns `invalid_client` without distinguishing unknown client from bad secret.

`private_key_jwt` assertion checks:

- `alg` pinned to the client’s registered asymmetric algorithm.
- `iss` and `sub` equal the client ID.
- `aud` equals the token endpoint URL.
- Keys come from `public_key_pem`, static `jwks_json`, or `jwks_uri` (HTTPS, or HTTP on loopback).
- `exp` required, lifetime at most 5 minutes.
- `jti` required; reuse within the assertion window is rejected.
- Signature verified with the client’s registered JWKS, `jwks_uri`, or PEM public key.
- A client may permit more than one method via `token_endpoint_auth_methods`.

## Endpoints

Public (per authorization server `default` shown):

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/.well-known/oauth-authorization-server/oauth2/default` | RFC 8414 metadata (path insertion) |
| GET | `/oauth2/default/.well-known/oauth-authorization-server` | Okta-style metadata alias |
| GET | `/oauth2/default/v1/keys` | JWKS |
| POST | `/oauth2/default/v1/token` | Client credentials token |
| POST | `/oauth2/default/v1/introspect` | RFC 7662, client authentication required |
| POST | `/oauth2/default/v1/revoke` | RFC 7009, client authentication required |

If the process hosts a single authorization server, `GET /.well-known/oauth-authorization-server` also serves that server’s metadata.

Admin API (separate bind address, default `127.0.0.1:9090`, bearer token from `TOKEN_MINT_ADMIN_TOKEN`):

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/admin/v1/servers` | List authorization servers |
| GET | `/admin/v1/servers/{id}` | Server detail without secrets or private keys |
| POST | `/admin/v1/servers/{id}/keys/rotate` | Rotate signing key |
| GET | `/admin/v1/servers/{id}/clients` | List clients (no secret material) |
| POST | `/admin/v1/servers/{id}/clients` | Register a client; response includes the generated secret once |

If `TOKEN_MINT_ADMIN_TOKEN` is unset, the admin listener does not start. The config file remains sufficient to run the mint.

Health: `GET /healthz` on the public listener.

Sample store API (default `127.0.0.1:8081`). Existing orders routes stay so scope-only tokens keep working:

| Method | Path | Required |
| --- | --- | --- |
| GET | `/healthz` | none |
| GET | `/v1/orders` | scope `orders:read` |
| POST | `/v1/orders` | scope `orders:write` |
| GET | `/v1/admin/stats` | scope `orders:admin` |
| GET | `/v1/inventory` | scope `inventory:read` |
| POST | `/v1/inventory` | scope `inventory:write` |
| GET | `/v1/refunds` | scope `refunds:read` |
| POST | `/v1/refunds` | scope `refunds:write`; amount above the limit also requires role `admin` |
| GET | `/v1/reports` | scope `reports:read` |
| GET | `/v1/audit` | scope `audit:read` |
| GET | `/v1/admin/users` | role `admin` |
| POST | `/v1/admin/users` | role `admin` |
| GET | `/.well-known/oauth-protected-resource` | RFC 9728 metadata |

Missing or invalid tokens are `401`. A valid token that lacks the required scope or role is `403`.

Demo role map:

| Role | Scopes |
| --- | --- |
| `viewer` | `orders:read` `inventory:read` `refunds:read` |
| `editor` | viewer scopes plus `orders:write` `inventory:write` `refunds:write` |
| `admin` | editor scopes plus `orders:admin` `reports:read` `audit:read` `users:admin` |
| `auditor` | `reports:read` `audit:read` |
| `billing-service` | `orders:read` `refunds:read` `refunds:write` |
| `inventory-sync` | `inventory:read` `inventory:write` |

`billing-service` can create a refund at or below the limit. A refund above the limit still needs the `admin` role, even with `refunds:write`.

## Threat model summary

Assets: signing private keys, client secrets, admin token, issued access tokens, revocation list, role assignments.

Trust boundaries: unauthenticated internet/clients → mint; mint → disk; resource API → JWKS; operator → admin API.

| Threat | Mitigation |
| --- | --- |
| Stolen bearer token | Short TTL; TLS required in any non-loopback deployment; revocation list keyed by `jti` |
| Algorithm confusion / `alg=none` | Verifier pins allowed algs; mint refuses to sign HMAC or `none` |
| Token substitution across APIs | Distinct `iss` and `aud` per authorization server; resource API checks both |
| Scope escalation at the resource | Middleware requires the route scope; token `scope` is authoritative and was filtered at mint time |
| Scope escalation at the token endpoint | Policy or role intersection; requested scopes not allowed yield `invalid_scope` |
| Role escalation at the token endpoint | Roles come from client config, not from the token request. A client cannot ask for `admin` |
| Role claim tampering | JWT signature covers `roles` and `scope`. Verifier rejects a modified payload |
| Confused deputy via role-only checks | Most routes still require a scope. Role checks are additional, not a replacement, except `/v1/admin/users` |
| Auditor overreach | `auditor` maps only to `reports:read` and `audit:read` |
| Large refund without admin | Amount above the configured limit requires the `admin` role after the `refunds:write` scope check |
| Client secret disclosure from disk | Argon2id hashes only after load; hashes never returned by admin list APIs |
| Client impersonation | Confidential client authentication required on token, introspect, and revoke |
| Assertion replay (`private_key_jwt`) | `jti` cache, short assertion lifetime, audience bound to this token endpoint |
| Key rotation cutting off live tokens | Retired public keys stay on JWKS until max TTL + skew elapses |
| JWKS spoofing | Resource API is configured with an explicit JWKS URL and issuer; demo binds to loopback |
| Introspection oracle | Introspect requires client authentication; inactive tokens return `{ "active": false }` only |
| Revocation oracle | RFC 7009 returns 200 regardless of token validity; a client may revoke only tokens whose `client_id` matches |
| Admin API exposure | Localhost bind by default; bearer token required; responses omit secrets and private keys |
| Log leakage | Access logs record client ID, grant, and outcome; never secrets, assertions, or raw tokens |
| Denial of service on token endpoint | Request body size limits; Argon2 parameters bounded; optional in-memory rate limit per client ID |
| Container port publish | Demo image listens on `0.0.0.0` with a documented demo-only config. Default and non-demo configs stay on loopback. `fast_hash` remains loopback-only |

Residual risks accepted:

- Loopback HTTP in the local demo. Production must terminate TLS.
- File-system key storage without envelope encryption.
- In-memory replay cache lost on restart (assertions are short-lived).
- No DPoP, so a stolen bearer token is usable by any holder until expiry or revocation.
- Resource servers that skip introspection will not see revocation until the token expires. That is the standard JWT tradeoff; TTL is kept short for that reason.
- Role names in the token are visible to any holder. They are not secrets; authorization still depends on the signature and the API checks.
- The sample store keeps orders, inventory, refunds, users, and the audit log in memory. Restart clears them.

## Key design tradeoffs

- **Roles plus scopes, not roles instead of scopes.** Operators assign roles. APIs enforce scopes so a route’s required permission stays a single string a reviewer can grep. Role checks cover the few actions that must stay tied to a named role.
- **No role hierarchy.** `admin` lists its scopes explicitly. Inheritance would hide privilege in config.
- **Role path does not require a policy.** Requiring both would break the “assign a role” admin story and add a second place to forget. Scope-only clients still need a policy, so existing configs keep working.
- **Omit `roles` on scope-only tokens.** Adding an empty claim would change tokens that current verifiers already accept. Compatibility wins.
- **Refund limit is an API check, not a mint check.** The mint does not see refund amounts. The resource server enforces the limit after verifying the token.
- **Docker demo bind is a separate config.** Publishing `-p 8080:8080` needs the process to listen on `0.0.0.0` inside the container. That bind lives only in the image’s demo config. `configs/demo.yaml` and the default listen address stay on `127.0.0.1`. Admin stays on loopback inside the container.

## Testing and quality

- Table-driven unit tests for policy evaluation, hashing, key rotation, JWT mint/verify, and role-to-scope derivation.
- HTTP tests for token, JWKS, metadata, introspection, revocation, and admin auth.
- Negative security tests: `alg=none`, HMAC algorithm confusion, wrong audience, wrong issuer, expired token, unknown `kid` / wrong key, tampered payload, scope escalation, role escalation, bad client secret, assertion replay.
- Table-driven matrix of role × endpoint × method with expected `200`/`201`/`403`/`401`.
- `go vet` and `golangci-lint` clean.
- `make demo` runs mint + store API offline, keeps the original allow/deny paths, and prints allow/deny for each demo role.
- GitHub Actions: `go test`, `go vet`, `golangci-lint`, Docker build. Actions pinned by full commit SHA. Workflow `permissions: contents: read`.

## Milestones

1. Record this plan.
2. Roles in config, role-aware policy evaluation, `roles` claim, backward-compatible scope-only path.
3. Role-check middleware and the sample store API, including the refund limit and auditor routes.
4. Test matrix, demo script, README role table, Docker bind fix.
5. Lint, tests, demo, adversarial review, CI green.

## Deferred work

**DPoP (RFC 9449)** is deferred. Binding tokens to a client-held key would reduce bearer-token theft, but it needs proof validation at both the token endpoint and every resource server, nonce handling, and a second middleware path. The mint documents bearer-token residual risk and keeps TTL short. A later milestone can add `dpop_jkt` confirmation claims and `Authorization: DPoP` verification without changing the policy model.

Also deferred: TLS configuration helpers, persistent audit log shipping, config hot-reload, a UI, role hierarchy, and admin-API assignment of roles (roles stay in YAML for this revision).
