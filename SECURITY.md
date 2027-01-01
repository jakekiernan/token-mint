# Security

Fixes land on `main`.

Do not file a public issue for a suspected vulnerability. Contact the repository owner via the GitHub profile for `jakekiernan` with a description, synthetic reproduction steps, and the affected commit.

Demo credentials in `configs/demo.yaml` and `testdata/` are local-only.

Access tokens are bearer tokens. DPoP is not implemented. Offline JWT verification does not see revocation until `exp`. The admin API binds to loopback by default and requires `TOKEN_MINT_ADMIN_TOKEN`. Role names in a token are not secrets; APIs still enforce scopes and, where required, roles after verifying the signature.
