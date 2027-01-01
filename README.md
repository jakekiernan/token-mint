# token-mint

[![CI](https://github.com/jakekiernan/token-mint/actions/workflows/ci.yml/badge.svg)](https://github.com/jakekiernan/token-mint/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`token-mint` is a Go OAuth 2.0 authorization server for machine clients. It issues short-lived, scoped JWT access tokens using the client credentials grant, in the same shape as an Okta custom authorization server: each server has its own issuer, audience, scopes, signing keys, and access policies. APIs verify those tokens offline from JWKS and enforce scopes per route.

This is a portfolio project. Demo clients, secrets, and keys are synthetic.

## Architecture

```mermaid
flowchart LR
  Client["API client"] -->|"client credentials"| Mint["token-mint"]
  Mint -->|"JWT"| Client
  Client -->|"Bearer"| API["resource API"]
  API -->|"JWKS"| Mint
```

More detail: [docs/architecture.md](docs/architecture.md) and [docs/plan.md](docs/plan.md).

## What it does

- Client credentials grant ([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) §4.4)
- Client authentication: `client_secret_basic`, `client_secret_post`, and `private_key_jwt` ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523))
- JWT access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) signed with ES256 (RS256 optional)
- JWKS publication and key rotation that keeps retired public keys until outstanding tokens expire
- Authorization server metadata ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414))
- Token introspection ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) and revocation ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009))
- Client secrets stored as Argon2id hashes
- YAML configuration plus a localhost admin API
- Reusable Go middleware in `pkg/verify` and a sample orders API

DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) is deferred. Access tokens are bearer tokens: a stolen token works until it expires or is revoked. Lifetimes default to five minutes for that reason.

## Quickstart

Requirements: Go 1.27.5+, `make`.

```bash
git clone https://github.com/jakekiernan/token-mint.git
cd token-mint
make demo
```

`make demo` builds the mint and sample API, starts both on loopback, and runs an allow/deny script. After modules are cached, it does not need network access.

Run the services yourself:

```bash
# terminal 1
go run ./cmd/mint -config configs/demo.yaml

# terminal 2
go run ./cmd/resource
```

Optional admin API (localhost only):

```bash
TOKEN_MINT_ADMIN_TOKEN=demo-admin-token go run ./cmd/mint -config configs/demo.yaml
```

## Curl examples

Synthetic demo credentials from `configs/demo.yaml`:

| Client | Auth method | Secret | Allowed scopes |
| --- | --- | --- | --- |
| `orders-reader` | `client_secret_basic` | `orders-reader-secret` | `orders:read` |
| `orders-writer` | `client_secret_post` | `orders-writer-secret` | `orders:read`, `orders:write` |
| `orders-svc` | `private_key_jwt` | `testdata/orders-svc-private.pem` | `orders:read`, `orders:write`, `orders:admin` |

Discover metadata and keys:

```bash
curl -s http://127.0.0.1:8080/oauth2/default/.well-known/oauth-authorization-server
curl -s http://127.0.0.1:8080/oauth2/default/v1/keys
```

Mint a reader token:

```bash
curl -s -u orders-reader:orders-reader-secret \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d grant_type=client_credentials \
  -d scope=orders:read \
  http://127.0.0.1:8080/oauth2/default/v1/token
```

Copy `access_token` from the JSON response, then call the sample API:

```bash
TOKEN='paste-access-token-here'
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/v1/orders
curl -s -o /dev/null -w "%{http_code}\n" -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"item":"gadget"}' \
  http://127.0.0.1:8081/v1/orders
```

The POST returns `403` because the reader token lacks `orders:write`.

Writer token with `client_secret_post`:

```bash
curl -s -H "Content-Type: application/x-www-form-urlencoded" \
  -d grant_type=client_credentials \
  -d client_id=orders-writer \
  -d client_secret=orders-writer-secret \
  -d 'scope=orders:read orders:write' \
  http://127.0.0.1:8080/oauth2/default/v1/token
```

Introspect and revoke:

```bash
curl -s -u orders-reader:orders-reader-secret \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=$TOKEN" \
  http://127.0.0.1:8080/oauth2/default/v1/introspect

curl -s -u orders-reader:orders-reader-secret \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=$TOKEN" \
  http://127.0.0.1:8080/oauth2/default/v1/revoke
```

A resource server that verifies JWTs offline will still accept a revoked token until `exp`. Introspection sees revocation immediately.

## Protecting an API

```go
v, err := verify.New(verify.Config{
    Issuer:      "http://127.0.0.1:8080/oauth2/default",
    Audience:    "api://orders",
    JWKSURL:     "http://127.0.0.1:8080/oauth2/default/v1/keys",
    AllowedAlgs: []string{"ES256"},
})
mux.Handle("GET /v1/orders", v.RequireScopes("orders:read")(listOrders))
```

The verifier pins the algorithm, requires `typ=at+jwt`, and checks issuer, audience, expiry, `iat`, `sub == client_id`, and clock skew (60s default). JWKS is refreshed on a TTL and on unknown `kid`, with a minimum refresh interval. Remote JWKS URLs must use HTTPS; HTTP is allowed on loopback for local demos.

## Configuration

`configs/demo.yaml` defines two authorization servers:

- `default` — audience `api://orders`
- `inventory` — audience `api://inventory`

A token minted by `inventory` is rejected by the orders API because `aud` does not match.

Plaintext `client_secret` values in the demo file are hashed at process start and then discarded. Production-style configs should store `client_secret_hash` instead. `fast_hash` is accepted only when `listen` is loopback.

Signing keys are written under `data_dir` with mode `0600`. The process refuses to load a key file with group or world permissions. Do not commit that directory.

Admin endpoints, when `TOKEN_MINT_ADMIN_TOKEN` is set:

- `GET /admin/v1/servers`
- `POST /admin/v1/servers/{id}/keys/rotate`
- `GET /admin/v1/servers/{id}/clients`
- `POST /admin/v1/servers/{id}/clients` with `id` and `policy` (returns the generated secret once)

The admin listener defaults to `127.0.0.1:9090` and refuses a non-loopback bind unless `allow_remote_admin` is set. Admin-created clients are persisted under `data_dir`.

## Security notes

- Token endpoint errors do not distinguish an unknown client from a bad secret.
- Requested scopes that a policy does not allow return `invalid_scope`; they are not silently dropped.
- Verifiers reject `alg=none` and HMAC algorithms.
- Introspection and revocation require client authentication.
- POST endpoints are rate-limited per client address.
- Demo HTTP is loopback-only. Terminate TLS before exposing the mint.
- See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Docker

```bash
docker build -t token-mint .
docker run --rm -p 8080:8080 token-mint
```

The image runs as a non-root user and starts the mint with the demo config. That config binds to loopback, so the published port is not a production deployment path. Supply a config that listens on the container interface only behind TLS.

## Tests

```bash
make test
make lint
make coverage
```

Tests include negative cases for `alg=none`, HMAC confusion, wrong audience, expiry, wrong key, tampered payloads, missing content type, and scope escalation.

## License

Apache License 2.0. See [LICENSE](LICENSE).
