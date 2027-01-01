# Contributing

Go 1.27.5+, `make`, `golangci-lint`.

```bash
make test
make lint
make demo
```

Synthetic fixtures only. Client authentication failures stay `invalid_client`. Do not log tokens, client secrets, or private keys. Authn/authz changes need a negative test. Pin GitHub Actions by commit SHA.

If a control is deferred, say why in the PR. CI runs race tests, lint, `govulncheck`, the demo, and a Docker build.
