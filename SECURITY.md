# Security Policy

## Supported versions

This repository is a portfolio authorization server. Security fixes land on `main`.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Email the repository owner through the contact method on the GitHub profile for `jakekiernan`, and include:

- a description of the issue
- reproduction steps using synthetic data only
- the affected commit or tag

You should receive an acknowledgement within seven days.

## Scope notes

- Demo credentials in `configs/demo.yaml` and `testdata/` are synthetic and local-only.
- Access tokens are bearer tokens. DPoP is not implemented.
- Resource servers that verify JWTs offline will not see revocation until `exp`.
- The admin API binds to loopback by default and requires `TOKEN_MINT_ADMIN_TOKEN`.
