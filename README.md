# token-mint

[![CI](https://github.com/jakekiernan/token-mint/actions/workflows/ci.yml/badge.svg)](https://github.com/jakekiernan/token-mint/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

OAuth 2.0 authorization server for machine clients. Each authorization server has its own issuer, audience, scopes, signing keys, and access policies. Clients use the client credentials grant; APIs verify the resulting JWT from JWKS and enforce scopes.

Demo credentials are synthetic. This is a portfolio project, not a hosted IdP.

## Run

Go 1.27.5+ and `make`.

```bash
git clone https://github.com/jakekiernan/token-mint.git
cd token-mint
make demo
```

`make demo` starts the mint and the sample orders API on loopback and walks allow/deny paths.

```bash
go run ./cmd/mint -config configs/demo.yaml
go run ./cmd/resource
```

Admin API, loopback only:

```bash
TOKEN_MINT_ADMIN_TOKEN=demo-admin-token go run ./cmd/mint -config configs/demo.yaml
```

## Tokens

| Client | Auth | Secret | Scopes |
| --- | --- | --- | --- |
| `orders-reader` | `client_secret_basic` | `orders-reader-secret` | `orders:read` |
| `orders-writer` | `client_secret_post` | `orders-writer-secret` | `orders:read` `orders:write` |
| `orders-svc` | `private_key_jwt` | `testdata/orders-svc-private.pem` | `orders:read` `orders:write` `orders:admin` |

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

## Resource servers

```go
v, err := verify.New(verify.Config{
    Issuer:      "http://127.0.0.1:8080/oauth2/default",
    Audience:    "api://orders",
    JWKSURL:     "http://127.0.0.1:8080/oauth2/default/v1/keys",
    AllowedAlgs: []string{"ES256"},
})
mux.Handle("GET /v1/orders", v.RequireScopes("orders:read")(listOrders))
```

The verifier pins alg, requires `typ=at+jwt`, and checks `iss`, `aud`, `exp`, `iat`, and `sub == client_id`. Clock skew defaults to 60s. JWKS URLs must be HTTPS, or HTTP on loopback.

## Config

`configs/demo.yaml` has two servers: `default` (`api://orders`) and `inventory` (`api://inventory`). An inventory token fails the orders API on `aud`.

Demo `client_secret` values are hashed at startup. Prefer `client_secret_hash` in any config that is not a local demo. `fast_hash` is allowed only when `listen` is loopback.

Keys live under `data_dir` at mode `0600`. The process will not load a key file with group or world bits.

Admin, when `TOKEN_MINT_ADMIN_TOKEN` is set:

- `GET /admin/v1/servers`
- `POST /admin/v1/servers/{id}/keys/rotate`
- `GET /admin/v1/servers/{id}/clients`
- `POST /admin/v1/servers/{id}/clients` with `id` and `policy`

Default admin bind is `127.0.0.1:9090`. Non-loopback requires `allow_remote_admin`.

## Notes

- Client authentication failures are all `invalid_client`.
- A requested scope the policy does not allow is `invalid_scope`.
- Verifiers reject `alg=none` and HMAC.
- Introspection and revocation require client authentication.
- POST endpoints are rate-limited per client address.
- Demo HTTP is loopback-only. Put TLS in front of anything else.
- DPoP is not implemented. Tokens are bearer tokens; default lifetime is five minutes.
- Reporting: [SECURITY.md](SECURITY.md). Design: [docs/plan.md](docs/plan.md).

## Docker

```bash
docker build -t token-mint .
docker run --rm -p 8080:8080 token-mint
```

The image runs as non-root with the demo config. That config binds loopback, so `-p 8080:8080` is not a deployment path.

## Tests

```bash
make test
make lint
make coverage
```

Negative cases include `alg=none`, HMAC confusion, wrong audience, expiry, wrong key, tampered payloads, missing content type, and scope escalation.

Apache-2.0. See [LICENSE](LICENSE).
