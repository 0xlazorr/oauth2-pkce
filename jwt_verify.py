"""RS256 JWT and JWKS verifier from scratch (rejects alg=none and algorithm confusion)."""

import base64
import hmac
import json
import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def jwk_to_rsa_public_key(jwk: dict) -> rsa.RSAPublicKey:
    """Construct an RSAPublicKey from a JSON Web Key (RFC 7517)."""
    if jwk.get("kty") != "RSA":
        raise ValueError(f"Unsupported JWK kty: {jwk.get('kty')}")
    if "alg" in jwk and jwk["alg"] != "RS256":
        raise ValueError(f"Unsupported JWK alg: {jwk['alg']}")
    n = int.from_bytes(_b64url_decode(jwk["n"]), "big")
    e = int.from_bytes(_b64url_decode(jwk["e"]), "big")
    return rsa.RSAPublicNumbers(e=e, n=n).public_key()


def select_key_from_jwks(jwks: dict, kid: str | None) -> rsa.RSAPublicKey:
    keys = jwks.get("keys", [])
    if not isinstance(keys, list) or not keys:
        raise ValueError("JWKS contains no keys")
    for entry in keys:
        if entry.get("use", "sig") != "sig":
            continue
        if kid is None or entry.get("kid") == kid:
            return jwk_to_rsa_public_key(entry)
    raise ValueError(f"No matching signing key in JWKS for kid={kid!r}")


def verify_id_token(
    token: str,
    public_key_or_jwks: rsa.RSAPublicKey | dict,
    expected_iss: str,
    expected_aud: str,
    expected_nonce: str,
    now: float | None = None,
    leeway_seconds: float = 0.0,
) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT structure")

    header_b64, payload_b64, sig_b64 = parts
    header = json.loads(_b64url_decode(header_b64))
    if header.get("alg") != "RS256":
        raise ValueError(f"Rejected JWT algorithm: {header.get('alg')}")

    if isinstance(public_key_or_jwks, dict):
        public_key = select_key_from_jwks(public_key_or_jwks, header.get("kid"))
    else:
        public_key = public_key_or_jwks

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = _b64url_decode(sig_b64)
    public_key.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())

    claims = json.loads(_b64url_decode(payload_b64))
    ts = time.time() if now is None else now

    if claims.get("iss") != expected_iss:
        raise ValueError("Issuer mismatch")

    aud_claim = claims.get("aud")
    if isinstance(aud_claim, str):
        if aud_claim != expected_aud:
            raise ValueError("Audience mismatch")
    elif isinstance(aud_claim, list):
        if expected_aud not in aud_claim:
            raise ValueError("Audience mismatch")
        if len(aud_claim) > 1 and claims.get("azp") not in (None, expected_aud):
            raise ValueError("Authorized party (azp) mismatch")
    else:
        raise ValueError("Missing or invalid audience claim")

    nonce_claim = claims.get("nonce")
    if not isinstance(nonce_claim, str) or not hmac.compare_digest(nonce_claim, expected_nonce):
        raise ValueError("Nonce mismatch")

    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        raise ValueError("Missing or non-numeric exp claim")
    if ts >= float(exp) + leeway_seconds:
        raise ValueError("Token expired")

    nbf = claims.get("nbf")
    if nbf is not None:
        if isinstance(nbf, bool) or not isinstance(nbf, (int, float)):
            raise ValueError("Invalid nbf claim")
        if ts + leeway_seconds < float(nbf):
            raise ValueError("Token not yet valid (nbf)")

    return claims
