"""Tests for OAuth2 PKCE flow, loopback callback server, JWKS, token refresh, and negative cases."""

import base64
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from client import OAuthPKCEFlow, receive_loopback_callback_once
from jwt_verify import verify_id_token
from pkce import build_auth_url, compute_challenge, generate_verifier
from tokens import exchange_code_for_tokens, load_encrypted_tokens, refresh_tokens, save_encrypted_tokens


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64url(n: int) -> str:
    length = (n.bit_length() + 7) // 8
    return _b64url(n.to_bytes(length, "big"))


def _make_jwt(header: dict, claims: dict, priv: rsa.RSAPrivateKey) -> str:
    h = _b64url(json.dumps(header).encode())
    p = _b64url(json.dumps(claims).encode())
    sig = priv.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{_b64url(sig)}"


def test_rfc7636_pkce_vector_and_bounds():
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert compute_challenge(verifier) == expected
    url = build_auth_url("https://idp/auth", "cid", "http://127.0.0.1/cb", "openid", "st1", expected, "n1")
    assert "code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" in url

    with pytest.raises(ValueError):
        generate_verifier(20)
    with pytest.raises(ValueError):
        compute_challenge("too_short")


def test_loopback_callback_state_verification_and_encrypted_tokens(tmp_path: Path):
    flow = OAuthPKCEFlow("https://idp/auth", "app1", "http://127.0.0.1/cb")
    flow.begin()
    srv, res = receive_loopback_callback_once(flow)
    port = srv.server_port

    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    # Wrong state -> 400 Bad Request
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/cb?code=abc&state=forged", timeout=3)
    assert exc_info.value.code == 400
    t.join(timeout=2)
    srv.server_close()
    assert "CSRF" in res["error"]

    # Restart flow with valid state -> 200 OK
    flow.begin()
    srv2, res2 = receive_loopback_callback_once(flow)
    port2 = srv2.server_port
    t2 = threading.Thread(target=srv2.handle_request, daemon=True)
    t2.start()
    with urllib.request.urlopen(f"http://127.0.0.1:{port2}/cb?code=one_time_code&state={flow.state_param}", timeout=3) as r:
        assert r.status == 200
    t2.join(timeout=2)
    srv2.server_close()
    assert res2["code"] == "one_time_code"

    # Exchange code with PKCE verifier checking & persist encrypted tokens
    expected_challenge = compute_challenge(flow.code_verifier)

    def mock_idp_token_post(url: str, form: dict[str, str]) -> dict:
        if form["grant_type"] == "authorization_code":
            if compute_challenge(form["code_verifier"]) != expected_challenge:
                raise ValueError("Invalid PKCE code_verifier")
            return {"access_token": "at_1", "id_token": "idt_1", "refresh_token": "rt_1"}
        if form["grant_type"] == "refresh_token" and form["refresh_token"] == "rt_1":
            return {"access_token": "at_2", "refresh_token": "rt_2"}
        raise ValueError("Denied")

    with pytest.raises(ValueError, match="PKCE"):
        exchange_code_for_tokens("https://idp/token", "app1", "http://127.0.0.1/cb", "one_time_code", "A" * 44, post_fn=mock_idp_token_post)

    toks = exchange_code_for_tokens("https://idp/token", "app1", "http://127.0.0.1/cb", "one_time_code", flow.code_verifier, post_fn=mock_idp_token_post)
    flow.mark_authenticated()
    tpath = tmp_path / "tokens.enc"
    save_encrypted_tokens(tpath, "local-pass", toks)
    loaded = load_encrypted_tokens(tpath, "local-pass")
    refreshed = refresh_tokens("https://idp/token", "app1", loaded["refresh_token"], post_fn=mock_idp_token_post)
    assert refreshed["access_token"] == "at_2"


def test_jwks_and_jwt_negative_matrix():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = priv.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": "key-2026",
                "use": "sig",
                "alg": "RS256",
                "n": _int_to_b64url(nums.n),
                "e": _int_to_b64url(nums.e),
            }
        ]
    }
    now = time.time()
    claims = {"iss": "https://idp", "aud": ["my-app"], "nonce": "n1", "exp": now + 300}
    tok = _make_jwt({"alg": "RS256", "typ": "JWT", "kid": "key-2026"}, claims, priv)
    assert verify_id_token(tok, jwks, "https://idp", "my-app", "n1", now=now)["iss"] == "https://idp"

    # Reject alg=none
    with pytest.raises(ValueError, match="algorithm"):
        verify_id_token(_make_jwt({"alg": "none"}, claims, priv), jwks, "https://idp", "my-app", "n1", now=now)

    # Reject tampered character
    tampered = tok[:-1] + ("A" if tok[-1] != "A" else "B")
    with pytest.raises(InvalidSignature):
        verify_id_token(tampered, jwks, "https://idp", "my-app", "n1", now=now)

    # Reject wrong audience
    with pytest.raises(ValueError, match="Audience"):
        verify_id_token(tok, jwks, "https://idp", "other-app", "n1", now=now)

    # Reject expired token
    with pytest.raises(ValueError, match="expired"):
        verify_id_token(tok, jwks, "https://idp", "my-app", "n1", now=now + 300)
