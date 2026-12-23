# oauth2-pkce

OAuth 2.0 Authorization Code + PKCE client and RS256 JWKS ID-token verifier.

## Architecture

Generates RFC 7636 S256 verifiers and challenges, runs a state-validating loopback callback server on 127.0.0.1, exchanges codes and refresh tokens, verifies RS256 JWT signatures and claims against provider JWKS while rejecting alg=none, and stores tokens encrypted on disk.

## Usage & Verification

```bash
pytest -q tests/test_oauth2.py
```
