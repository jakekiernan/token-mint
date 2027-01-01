# token-mint

[![CI](https://github.com/jakekiernan/token-mint/actions/workflows/ci.yml/badge.svg)](https://github.com/jakekiernan/token-mint/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

OAuth 2.0 authorization server for machine clients. Each authorization server has its own issuer, audience, scopes, signing keys, and access policies. Clients use the client credentials grant; APIs verify the resulting JWT from JWKS and enforce scopes. Clients can also be assigned roles; the mint puts those roles and the derived scopes in the token.

Demo credentials are synthetic. This is a portfolio project, not a hosted IdP.

## Run

Go 1.27.5+ and `make`.

```bash
git clone https://github.com/jakekiernan/token-mint.git
cd token-mint
make demo
```

`make demo` starts the mint and the sample store API on loopback, walks the original allow/deny paths, mints a token per role and prints ALLOW/DENY for each store route, then shows a DPoP-bound token accepted and a replayed or mismatched proof rejected.

```bash
go run ./cmd/mint -config configs/demo.yaml
go run ./cmd/resource
```

Admin API, loopback only:

```bash
TOKEN_MINT_ADMIN_TOKEN=demo-admin-token go run ./cmd/mint -config configs/demo.yaml
```

## Tokens

Scope-only clients, unchanged from the first release:

| Client | Auth | Secret | Scopes |
| --- | --- | --- | --- |
| `orders-reader` | `client_secret_basic` | `orders-reader-secret` | `orders:read` |
| `orders-writer` | `client_secret_post` | `orders-writer-secret` | `orders:read` `orders:write` |
| `orders-svc` | `private_key_jwt` | `testdata/orders-svc-private.pem` | `orders:read` `orders:write` `orders:admin` |
| `orders-dpop` | `client_secret_basic` | `orders-dpop-secret` | `orders:read` |

`private_key_jwt` clients register `public_key_pem`, `jwks_json`, or `jwks_uri`. Assertions must use `aud` equal to the token endpoint, a short `exp`, and a unique `jti`. A client may list more than one method in `token_endpoint_auth_methods`. `client_secret_basic` and `client_secret_post` are unchanged.

`orders-dpop` sets `dpop_bound_access_tokens`. The token request must carry a DPoP proof. The mint returns `token_type: DPoP` and a `cnf.jkt` claim. The store API then requires `Authorization: DPoP` plus a fresh proof with `ath`. Both ends require a server nonce (`DPoP-Nonce` / `use_dpop_nonce`).

Role clients (`client_secret_basic`; omit `scope` to receive the role's full set):

| Client | Secret | Role |
| --- | --- | --- |
| `store-viewer` | `store-viewer-secret` | `viewer` |
| `store-editor` | `store-editor-secret` | `editor` |
| `store-admin` | `store-admin-secret` | `admin` |
| `store-auditor` | `store-auditor-secret` | `auditor` |
| `billing-service` | `billing-service-secret` | `billing-service` |
| `inventory-sync` | `inventory-sync-secret` | `inventory-sync` |

```bash
curl -s http://127.0.0.1:8080/oauth2/default/.well-known/oauth-authorization-server
curl -s http://127.0.0.1:8080/oauth2/default/v1/keys

curl -s -u orders-reader:orders-reader-secret \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d grant_type=client_credentials \
  -d scope=orders:read \
  http://127.0.0.1:8080/oauth2/default/v1/token
```

Copy `access_token`, then:

```bash
TOKEN='paste-access-token-here'
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/v1/orders
curl -s -o /dev/null -w "%{http_code}\n" -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"item":"gadget"}' \
  http://127.0.0.1:8081/v1/orders
```

The POST is `403`: the reader token has no `orders:write`.

```bash
curl -s -H "Content-Type: application/x-www-form-urlencoded" \
  -d grant_type=client_credentials \
  -d client_id=orders-writer \
  -d client_secret=orders-writer-secret \
  -d 'scope=orders:read orders:write' \
  http://127.0.0.1:8080/oauth2/default/v1/token

curl -s -u orders-reader:orders-reader-secret \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=$TOKEN" \
  http://127.0.0.1:8080/oauth2/default/v1/introspect

curl -s -u orders-reader:orders-reader-secret \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=$TOKEN" \
  http://127.0.0.1:8080/oauth2/default/v1/revoke
```

Offline JWT verification will still accept a revoked token until `exp`. Introspection will not.

## Roles and scopes

Roles are how operators assign access. Scopes are how the API enforces least privilege. A viewer token carries `roles: ["viewer"]` and only the viewer scopes; a write route still checks `orders:write`, not the role name. Role checks are used where a scope is not enough: `/v1/admin/users` requires `admin`, and a refund above `-refund-limit-cents` (default 10000) requires `admin` even when the token has `refunds:write`.

A config with no `roles` key behaves as before. Scope-only tokens omit the `roles` claim.

| Role | GET /v1/orders | POST /v1/orders | GET /v1/inventory | POST /v1/inventory | GET /v1/refunds | POST /v1/refunds ≤ limit | POST /v1/refunds > limit | GET /v1/reports | GET /v1/audit | GET/POST /v1/admin/users |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `viewer` | 200 | 403 | 200 | 403 | 200 | 403 | 403 | 403 | 403 | 403 |
| `editor` | 200 | 201 | 200 | 200 | 200 | 201 | 403 | 403 | 403 | 403 |
| `admin` | 200 | 201 | 200 | 200 | 200 | 201 | 201 | 200 | 200 | 200/201 |
| `auditor` | 403 | 403 | 403 | 403 | 403 | 403 | 403 | 200 | 200 | 403 |
| `billing-service` | 200 | 403 | 403 | 403 | 200 | 201 | 403 | 403 | 403 | 403 |
| `inventory-sync` | 403 | 403 | 200 | 200 | 403 | 403 | 403 | 403 | 403 | 403 |

Missing or invalid tokens are `401` on every protected route. `auditor` can read reports and the audit log and nothing else.

`make demo` prints one line per role and route, for example:

```
viewer GET /v1/orders -> 200 ALLOW
viewer POST /v1/orders -> 403 DENY
auditor GET /v1/reports -> 200 ALLOW
billing-service POST /v1/refunds -> 201 ALLOW
admin POST /v1/refunds -> 201 ALLOW
```

## Resource servers

```go
v, err := verify.New(verify.Config{
    Issuer:      "http://127.0.0.1:8080/oauth2/default",
    Audience:    "api://orders",
    JWKSURL:     "http://127.0.0.1:8080/oauth2/default/v1/keys",
    AllowedAlgs: []string{"ES256"},
})
mux.Handle("GET /v1/orders", v.RequireScopes("orders:read")(listOrders))
mux.Handle("GET /v1/admin/users", v.RequireRoles("admin")(listUsers))
```

The verifier pins alg, requires `typ=at+jwt`, and checks `iss`, `aud`, `exp`, `iat`, and `sub == client_id`. A JWT with `typ=JWT` is rejected. Clock skew defaults to 60s. JWKS URLs must be HTTPS, or HTTP on loopback. Tokens without a `roles` claim still verify. A token with `cnf.jkt` is accepted only with a matching DPoP proof (`htm`, `htu`, `iat`, `ath`, nonce, unused `jti`). Bearer tokens without `cnf` stay valid.

The sample store API publishes RFC 9728 metadata:

```bash
curl -s http://127.0.0.1:8081/.well-known/oauth-protected-resource
```

A 401 from the store API includes `resource_metadata` in `WWW-Authenticate`.

## Config

`configs/demo.yaml` has two servers: `default` (`api://orders`) and `inventory` (`api://inventory`). An inventory token fails the store API on `aud`. Existing scope-only clients keep their access policies. Role clients list `roles`; each role lists scopes from the server catalog.

Demo `client_secret` values are hashed at startup. Prefer `client_secret_hash` in any config that is not a local demo. `fast_hash` is allowed only when `listen` is loopback.

Keys live under `data_dir` at mode `0600`. The process will not load a key file with group or world bits.

Admin, when `TOKEN_MINT_ADMIN_TOKEN` is set:

- `GET /admin/v1/servers`
- `POST /admin/v1/servers/{id}/keys/rotate`
- `GET /admin/v1/servers/{id}/clients`
- `POST /admin/v1/servers/{id}/clients` with `id` and `policy`

Default admin bind is `127.0.0.1:9090`. Non-loopback requires `allow_remote_admin`. Role assignment stays in YAML; the admin API still registers scope-only clients against a policy.

## Notes

- Client authentication failures are all `invalid_client`.
- A requested scope the policy or assigned roles do not allow is `invalid_scope`.
- Clients cannot request a role at the token endpoint. Roles come from config.
- Verifiers reject `alg=none` and HMAC.
- Introspection and revocation require client authentication.
- POST endpoints are rate-limited per client address.
- Demo HTTP is loopback-only. Put TLS in front of anything else.
- Clients without `dpop_bound_access_tokens` still receive bearer tokens. Default lifetime is five minutes.
- DPoP proofs are sender-constrained to the client's proof key. Replay caches are in-memory.
- Reporting: [SECURITY.md](SECURITY.md). Design: [docs/plan.md](docs/plan.md).

## Docker

```bash
docker build -t token-mint .
docker run --rm -p 8080:8080 token-mint
curl -s http://127.0.0.1:8080/healthz
```

The image runs as non-root and loads `configs/docker-demo.yaml`, which binds `0.0.0.0:8080` so `-p 8080:8080` works and writes keys under `/tmp/token-mint`. That bind is demo-only. `configs/demo.yaml` and the process default remain `127.0.0.1`. Admin stays on loopback inside the container. `fast_hash` is off in the image because the listen address is not loopback.

## Tests

```bash
make test
make lint
make coverage
```

Negative cases include `alg=none`, HMAC confusion, wrong audience, expiry, wrong key, tampered payloads, missing content type, `typ=JWT`, assertion replay, assertion `aud`/`exp` failures, DPoP `htm`/`htu`/`iat` failures, DPoP `jti` replay, `cnf.jkt` mismatch, DPoP `ath` mismatch, nonce challenges, scope escalation, role escalation, auditor overreach, and refunds above the limit without `admin`.

Apache-2.0. See [LICENSE](LICENSE).
