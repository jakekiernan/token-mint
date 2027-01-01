# Contributing

## Setup

- Go 1.27.5 or later
- `make`, `golangci-lint`

```bash
make test
make lint
make demo
```

## Rules

- Use synthetic fixtures only. Do not add employer names, hostnames, credentials, or production data.
- Keep OAuth error responses generic for client authentication failures.
- Do not log access tokens, client secrets, or private keys.
- Add a negative test for every authn/authz change.
- Pin GitHub Actions by full commit SHA.

## Pull requests

Describe the security tradeoff if a control is deferred. CI must pass: tests with the race detector, lint, `govulncheck`, demo, and Docker build.
