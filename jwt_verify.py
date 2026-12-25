"""RS256 JWT and JWKS verifier from scratch (rejects alg=none and algorithm confusion)."""

import base64
import binascii
import hmac
import json
import math
import re
import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_B64URL_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")
MIN_RSA_KEY_BITS = 2048


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Rejected non-finite JSON constant: {value}")


def _b64url_decode(data: str) -> bytes:
    if not isinstance(data, str) or not _B64URL_RE.fullmatch(data):
        raise ValueError("Invalid base64url encoding")
    if len(data) % 4 == 1:
        raise ValueError("Invalid base64url length")
    pad = "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(data + pad)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64url payload") from exc


def _decode_json_object(raw: bytes, label: str) -> dict:
    try:
        parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JWT {label} JSON") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"JWT {label} must be a JSON object")
    return parsed


def _validate_rsa_public_key(key: rsa.RSAPublicKey) -> rsa.RSAPublicKey:
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("Public key must be an RSAPublicKey")
    if key.key_size < MIN_RSA_KEY_BITS:
        raise ValueError(f"RSA key size {key.key_size} below minimum {MIN_RSA_KEY_BITS} bits")
    return key


def jwk_to_rsa_public_key(jwk: dict) -> rsa.RSAPublicKey:
    """Construct an RSAPublicKey from a JSON Web Key (RFC 7517)."""
    if not isinstance(jwk, dict):
        raise ValueError("JWK entry must be a JSON object")
    if jwk.get("kty") != "RSA":
        raise ValueError(f"Unsupported JWK kty: {jwk.get('kty')}")
    if "alg" in jwk and jwk["alg"] != "RS256":
        raise ValueError(f"Unsupported JWK alg: {jwk['alg']}")

    n_b64 = jwk.get("n")
    e_b64 = jwk.get("e")
    if not isinstance(n_b64, str) or not isinstance(e_b64, str):
        raise ValueError("JWK missing required RSA parameters 'n' or 'e'")

    n = int.from_bytes(_b64url_decode(n_b64), "big")
    e = int.from_bytes(_b64url_decode(e_b64), "big")
    if n <= 0 or e < 3 or e % 2 == 0:
        raise ValueError("Invalid RSA modulus or public exponent")

    try:
        pub = rsa.RSAPublicNumbers(e=e, n=n).public_key()
    except ValueError as exc:
        raise ValueError("Invalid RSA public key parameters") from exc
    return _validate_rsa_public_key(pub)


def select_key_from_jwks(jwks: dict, kid: str | None) -> rsa.RSAPublicKey:
    if not isinstance(jwks, dict):
        raise ValueError("JWKS must be a JSON object")
    keys = jwks.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError("JWKS contains no keys")
    if kid is not None and (not isinstance(kid, str) or not kid):
        raise ValueError("Invalid JWT kid header")

    seen_kids: set[str] = set()
    sig_entries: list[dict] = []
    for entry in keys:
        if not isinstance(entry, dict):
            raise ValueError("JWKS contains non-object key entry")
        entry_kid = entry.get("kid")
        if entry_kid is not None:
            if not isinstance(entry_kid, str):
                raise ValueError("JWKS entry has non-string kid")
            if entry_kid in seen_kids:
                raise ValueError(f"Duplicate kid in JWKS: {entry_kid!r}")
            seen_kids.add(entry_kid)
        if entry.get("use", "sig") == "sig":
            sig_entries.append(entry)

    if kid is not None:
        matches = [entry for entry in sig_entries if entry.get("kid") == kid]
        if not matches:
            raise ValueError(f"No matching signing key in JWKS for kid={kid!r}")
        return jwk_to_rsa_public_key(matches[0])

    if len(sig_entries) != 1:
        raise ValueError("Ambiguous JWKS: token missing kid and JWKS does not have a single signing key")
    return jwk_to_rsa_public_key(sig_entries[0])


def verify_id_token(
    token: str,
    public_key_or_jwks: rsa.RSAPublicKey | dict,
    expected_iss: str,
    expected_aud: str,
    expected_nonce: str,
    now: float | None = None,
    leeway_seconds: float = 0.0,
) -> dict:
    if isinstance(leeway_seconds, bool) or not isinstance(leeway_seconds, (int, float)):
        raise ValueError("leeway_seconds must be a finite non-negative number")
    if not math.isfinite(leeway_seconds) or leeway_seconds < 0:
        raise ValueError("leeway_seconds must be a finite non-negative number")

    if now is not None:
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise ValueError("now must be a finite number")

    if not isinstance(token, str):
        raise ValueError("Invalid JWT structure")
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT structure")

    header_b64, payload_b64, sig_b64 = parts
    header = _decode_json_object(_b64url_decode(header_b64), "header")
    if "crit" in header:
        raise ValueError(f"Unsupported critical JWT header extension: {header['crit']!r}")
    if header.get("alg") != "RS256":
        raise ValueError(f"Rejected JWT algorithm: {header.get('alg')}")

    if isinstance(public_key_or_jwks, dict):
        public_key = select_key_from_jwks(public_key_or_jwks, header.get("kid"))
    else:
        public_key = _validate_rsa_public_key(public_key_or_jwks)

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = _b64url_decode(sig_b64)
    public_key.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())

    claims = _decode_json_object(_b64url_decode(payload_b64), "payload")
    ts = time.time() if now is None else float(now)

    if claims.get("iss") != expected_iss:
        raise ValueError("Issuer mismatch")

    aud_claim = claims.get("aud")
    if isinstance(aud_claim, str):
        if aud_claim != expected_aud:
            raise ValueError("Audience mismatch")
    elif isinstance(aud_claim, list) and aud_claim and all(isinstance(a, str) for a in aud_claim):
        if expected_aud not in aud_claim:
            raise ValueError("Audience mismatch")
        if len(aud_claim) > 1:
            azp = claims.get("azp")
            if not isinstance(azp, str) or azp != expected_aud:
                raise ValueError("Authorized party (azp) required and must match expected audience")
    else:
        raise ValueError("Missing or invalid audience claim")

    if "azp" in claims:
        azp = claims["azp"]
        if not isinstance(azp, str) or azp != expected_aud:
            raise ValueError("Authorized party (azp) mismatch")

    nonce_claim = claims.get("nonce")
    if not isinstance(nonce_claim, str) or not hmac.compare_digest(nonce_claim, expected_nonce):
        raise ValueError("Nonce mismatch")

    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(exp):
        raise ValueError("Missing or invalid exp claim")
    if ts >= float(exp) + float(leeway_seconds):
        raise ValueError("Token expired")

    nbf = claims.get("nbf")
    if nbf is not None:
        if isinstance(nbf, bool) or not isinstance(nbf, (int, float)) or not math.isfinite(nbf):
            raise ValueError("Invalid nbf claim")
        if ts + float(leeway_seconds) < float(nbf):
            raise ValueError("Token not yet valid (nbf)")

    return claims
