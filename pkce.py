"""PKCE (RFC 7636) verifier, challenge, and authorization URL builder."""

import base64
import hashlib
import re
import secrets
import string
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

RFC7636_ALPHABET = string.ascii_letters + string.digits + "-._~"
VERIFIER_RE = re.compile(r"\A[A-Za-z0-9\-._~]{43,128}\Z")


def generate_verifier(length: int = 64) -> str:
    """Generate a cryptographically random RFC 7636 code_verifier (43..128 unreserved chars)."""
    if isinstance(length, bool) or not isinstance(length, int) or not (43 <= length <= 128):
        raise ValueError("PKCE code_verifier length must be between 43 and 128 characters")
    return "".join(secrets.choice(RFC7636_ALPHABET) for _ in range(length))


def compute_challenge(verifier: str) -> str:
    """Compute S256 code_challenge = BASE64URL(SHA256(ASCII(verifier)))."""
    if not isinstance(verifier, str) or not VERIFIER_RE.fullmatch(verifier):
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

    parts = urlsplit(auth_endpoint)
    if parts.scheme not in ("https", "http") or not parts.netloc:
        raise ValueError("auth_endpoint must be a valid http(s) URL")
    if parts.fragment:
        raise ValueError("auth_endpoint must not include a URI fragment")

    oauth_params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "nonce": nonce,
    }
    existing = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k not in oauth_params
    ]
    merged = existing + list(oauth_params.items())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(merged), ""))
