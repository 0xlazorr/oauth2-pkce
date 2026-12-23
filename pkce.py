"""PKCE (RFC 7636) verifier, challenge, and authorization URL builder."""

import base64
import hashlib
import re
import secrets
import string
from urllib.parse import urlencode

RFC7636_ALPHABET = string.ascii_letters + string.digits + "-._~"
VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


def generate_verifier(length: int = 64) -> str:
    """Generate a cryptographically random RFC 7636 code_verifier (43..128 unreserved chars)."""
    if not (43 <= length <= 128):
        raise ValueError("PKCE code_verifier length must be between 43 and 128 characters")
    return "".join(secrets.choice(RFC7636_ALPHABET) for _ in range(length))


def compute_challenge(verifier: str) -> str:
    """Compute S256 code_challenge = BASE64URL(SHA256(ASCII(verifier)))."""
    if not VERIFIER_RE.match(verifier):
        raise ValueError("Invalid RFC 7636 code_verifier format or length")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_auth_url(
    auth_endpoint: str,
    client_id: str,
    redirect_uri: str,
    scope: str,
    state: str,
    code_challenge: str,
    nonce: str,
) -> str:
    if not state or not nonce or not code_challenge:
        raise ValueError("state, nonce, and code_challenge are mandatory")
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "nonce": nonce,
    }
    return f"{auth_endpoint}?{urlencode(params)}"
