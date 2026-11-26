# OIDC / JWT Authentication & Scope Failures (HTTP 401 & 403)

## Token Expiration & JWKS Rotation (401 Unauthorized)

1. Inspect the `exp` and `iss` claims; refresh tokens proactively 60 seconds prior to `exp`.
2. Check NTP clock drift across worker nodes (`chronyc tracking`); drift above 30 seconds invalidates newly minted tokens.
3. Clear stale JWKS signing-key caches if the identity provider recently rotated signing keys (`kid` mismatch).

## Missing RBAC Scopes & Egress Allowlists (403 Forbidden)

1. Compare JWT `scope` / `scp` claims against the target route's required permission policy in `rbac-manifest.yaml`.
2. Verify cluster NAT Gateway egress IPs match the upstream API gateway WAF allowlist.
