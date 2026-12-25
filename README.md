# oauth2-pkce

OAuth 2.0 Authorization Code + PKCE client and RS256 JWKS ID-token verifier.

## Architecture

Generates RFC 7636 S256 verifiers and challenges, runs a state-validating loopback callback server on 127.0.0.1 with strict path and parameter checks, exchanges codes and refresh tokens over HTTPS, verifies RS256 JWT signatures and OIDC claims (`iss`, `aud`, `azp`, `nonce`, `exp`, `nbf`, `crit`) against provider JWKS while rejecting `alg=none` and weak keys, and stores tokens encrypted on disk with Argon2id + AES-256-GCM.

## Local Identity Provider (Optional)

A local Keycloak container is configured in `docker-compose.yml` for interactive integration testing on `127.0.0.1:8080`:

```bash
docker compose up -d
```

## Usage & Verification

```bash
pytest -q tests/test_oauth2.py
```
