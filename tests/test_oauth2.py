"""Tests for OAuth2 PKCE flow, loopback callback server, JWKS, token refresh, and negative cases."""

import base64
import http.server
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from client import OAuthPKCEFlow, OAuthState, receive_loopback_callback_once
from jwt_verify import jwk_to_rsa_public_key, select_key_from_jwks, verify_id_token
from pkce import build_auth_url, compute_challenge, generate_verifier
from tokens import (
    DEFAULT_ARGON2_MEMORY_COST,
    DEFAULT_ARGON2_TIME_COST,
    _default_post_form,
    exchange_code_for_tokens,
    load_encrypted_tokens,
    refresh_tokens,
    save_encrypted_tokens,
)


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


def _make_raw_jwt(header_raw: bytes, payload_raw: bytes, priv: rsa.RSAPrivateKey) -> str:
    h = _b64url(header_raw)
    p = _b64url(payload_raw)
    sig = priv.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{_b64url(sig)}"


def _rsa_jwk(priv: rsa.RSAPrivateKey, kid: str | None = "key-2026") -> dict:
    nums = priv.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "n": _int_to_b64url(nums.n),
        "e": _int_to_b64url(nums.e),
    }
    if kid is not None:
        jwk["kid"] = kid
    return jwk


def test_rfc7636_pkce_vector_bounds_newline_and_query_merge():
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert compute_challenge(verifier) == expected

    # Trailing newline must be rejected (\Z / fullmatch)
    with pytest.raises(ValueError, match="code_verifier"):
        compute_challenge(verifier + "\n")

    # Query merging avoids double '?'
    url = build_auth_url(
        "https://idp/auth?tenant=acme&prompt=login",
        "cid",
        "http://127.0.0.1/cb",
        "openid",
        "st1",
        expected,
        "n1",
    )
    assert url.count("?") == 1
    assert "tenant=acme" in url
    assert "prompt=login" in url
    assert "code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" in url

    with pytest.raises(ValueError):
        generate_verifier(20)
    with pytest.raises(ValueError):
        compute_challenge("too_short")


def test_loopback_callback_paths_favicon_headers_errors_and_fsm(tmp_path: Path):
    flow = OAuthPKCEFlow("https://idp/auth", "app1", "http://127.0.0.1/cb")

    # Reject non-loopback host
    with pytest.raises(ValueError, match="non-loopback"):
        receive_loopback_callback_once(flow, host="0.0.0.0")

    flow.begin()
    assert flow.fsm_state is OAuthState.AUTHORIZING
    orig_state = flow.state_param
    orig_nonce = flow.nonce
    orig_verifier = flow.code_verifier

    # Illegal FSM transition must NOT mutate existing credentials
    with pytest.raises(RuntimeError, match="Illegal OAuth FSM transition"):
        flow.begin()
    assert flow.state_param == orig_state
    assert flow.nonce == orig_nonce
    assert flow.code_verifier == orig_verifier

    # Serve /favicon.ico (404, ignored without failing flow), then wrong state (400)
    srv, res = receive_loopback_callback_once(flow)
    port = srv.server_port

    def serve_two() -> None:
        srv.handle_request()
        srv.handle_request()

    t = threading.Thread(target=serve_two, daemon=True)
    t.start()

    with pytest.raises(urllib.error.HTTPError) as fav_exc:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/favicon.ico", timeout=3)
    assert fav_exc.value.code == 404
    assert fav_exc.value.headers.get("Cache-Control") == "no-store"
    assert flow.fsm_state is OAuthState.AUTHORIZING

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/cb?code=abc&state=forged", timeout=3)
    assert exc_info.value.code == 400
    assert exc_info.value.headers.get("Cache-Control") == "no-store"
    t.join(timeout=2)
    srv.server_close()
    assert "CSRF" in res["error"]
    assert flow.fsm_state is OAuthState.FAILED
    assert flow.state_param == ""
    assert flow.code_verifier == ""

    # Provider ?error=... transitions to FAILED and clears credentials
    flow.begin()
    with pytest.raises(ValueError, match="access_denied"):
        flow.validate_callback("error=access_denied&state=ignored")
    assert flow.fsm_state is OAuthState.FAILED
    assert flow.nonce == ""

    # Duplicate query parameters rejected
    flow.begin()
    with pytest.raises(ValueError, match="Duplicate query parameter"):
        flow.validate_callback(f"code=a&code=b&state={flow.state_param}")
    assert flow.fsm_state is OAuthState.FAILED

    # CODE_RECEIVED -> FAILED transition clears one-time credentials
    flow.begin()
    flow.validate_callback(f"code=tmp_code&state={flow.state_param}")
    assert flow.fsm_state is OAuthState.CODE_RECEIVED
    assert flow.state_param == ""
    flow.mark_failed()
    assert flow.fsm_state is OAuthState.FAILED
    assert flow.code_verifier == ""
    assert flow.auth_code == ""

    # Restart flow with valid state -> 200 OK
    flow.begin()
    srv2, res2 = receive_loopback_callback_once(flow)
    port2 = srv2.server_port
    t2 = threading.Thread(target=srv2.handle_request, daemon=True)
    t2.start()
    with urllib.request.urlopen(f"http://127.0.0.1:{port2}/cb?code=one_time_code&state={flow.state_param}", timeout=3) as r:
        assert r.status == 200
        assert r.headers.get("Cache-Control") == "no-store"
    t2.join(timeout=2)
    srv2.server_close()
    assert res2["code"] == "one_time_code"
    assert flow.fsm_state is OAuthState.CODE_RECEIVED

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
    assert flow.fsm_state is OAuthState.AUTHENTICATED
    assert flow.code_verifier == ""
    assert flow.nonce == ""
    assert flow.auth_code == ""

    tpath = tmp_path / "tokens.enc"
    save_encrypted_tokens(tpath, "local-pass", toks, time_cost=1, memory_cost=8192)
    loaded = load_encrypted_tokens(tpath, "local-pass")
    refreshed = refresh_tokens("https://idp/token", "app1", loaded["refresh_token"], post_fn=mock_idp_token_post)
    assert refreshed["access_token"] == "at_2"


def test_encrypted_tokens_tamper_wrong_passphrase_and_owasp_defaults(tmp_path: Path):
    assert DEFAULT_ARGON2_MEMORY_COST >= 65536
    assert DEFAULT_ARGON2_TIME_COST >= 3

    tpath = tmp_path / "tok.enc"
    save_encrypted_tokens(tpath, "pw-1", {"access_token": "secret"}, time_cost=1, memory_cost=8192)

    # Wrong passphrase rejected
    with pytest.raises(InvalidTag):
        load_encrypted_tokens(tpath, "wrong-pw")

    # Tampered ciphertext rejected
    raw = bytearray(tpath.read_bytes())
    raw[-1] ^= 0xFF
    tampered_path = tmp_path / "tok_tampered.enc"
    tampered_path.write_bytes(bytes(raw))
    with pytest.raises(InvalidTag):
        load_encrypted_tokens(tampered_path, "pw-1")

    # Tampered KDF header (covered by AAD) rejected
    raw2 = bytearray(tpath.read_bytes())
    raw2[16] ^= 0x01
    hdr_tampered = tmp_path / "tok_hdr_tampered.enc"
    hdr_tampered.write_bytes(bytes(raw2))
    with pytest.raises((InvalidTag, ValueError)):
        load_encrypted_tokens(hdr_tampered, "pw-1")

    # Default OWASP params round-trip cleanly
    owasp_path = tmp_path / "tok_owasp.enc"
    save_encrypted_tokens(owasp_path, "strong-pw", {"access_token": "ok"})
    assert load_encrypted_tokens(owasp_path, "strong-pw") == {"access_token": "ok"}


def test_default_post_form_enforces_https_and_optional_loopback():
    with pytest.raises(ValueError, match="https://"):
        _default_post_form("http://example.com/token", {"grant_type": "authorization_code"})
    with pytest.raises(ValueError, match="https://"):
        _default_post_form("http://127.0.0.1:9999/token", {"grant_type": "authorization_code"})
    with pytest.raises(ValueError, match="https://"):
        _default_post_form("file:///etc/passwd", {"grant_type": "authorization_code"})

    class TokenStub(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({"access_token": "loop_at", "id_token": "loop_id"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), TokenStub)
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    try:
        res = _default_post_form(
            f"http://127.0.0.1:{srv.server_port}/token",
            {"grant_type": "authorization_code"},
            allow_loopback_http=True,
        )
        assert res["access_token"] == "loop_at"
    finally:
        t.join(timeout=2)
        srv.server_close()


def test_jwks_and_jwt_comprehensive_security_matrix():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwks = {"keys": [_rsa_jwk(priv, "key-2026")]}
    now = time.time()
    base_claims = {"iss": "https://idp", "aud": ["my-app"], "nonce": "n1", "exp": now + 300}
    header = {"alg": "RS256", "typ": "JWT", "kid": "key-2026"}
    tok = _make_jwt(header, base_claims, priv)
    assert verify_id_token(tok, jwks, "https://idp", "my-app", "n1", now=now)["iss"] == "https://idp"

    # Reject alg=none
    with pytest.raises(ValueError, match="algorithm"):
        verify_id_token(_make_jwt({"alg": "none"}, base_claims, priv), jwks, "https://idp", "my-app", "n1", now=now)

    # Reject crit header
    with pytest.raises(ValueError, match="critical"):
        verify_id_token(
            _make_jwt({"alg": "RS256", "kid": "key-2026", "crit": ["exp"]}, base_claims, priv),
            jwks,
            "https://idp",
            "my-app",
            "n1",
            now=now,
        )

    # Reject NaN / Infinity exp via parse_constant
    nan_payload = (
        f'{{"iss":"https://idp","aud":"my-app","nonce":"n1","exp":NaN}}'
    ).encode()
    nan_tok = _make_raw_jwt(json.dumps(header).encode(), nan_payload, priv)
    with pytest.raises(ValueError, match="non-finite"):
        verify_id_token(nan_tok, jwks, "https://idp", "my-app", "n1", now=now)

    inf_payload = (
        f'{{"iss":"https://idp","aud":"my-app","nonce":"n1","exp":Infinity}}'
    ).encode()
    inf_tok = _make_raw_jwt(json.dumps(header).encode(), inf_payload, priv)
    with pytest.raises(ValueError, match="non-finite"):
        verify_id_token(inf_tok, jwks, "https://idp", "my-app", "n1", now=now)

    # Reject non-dict JSON payload
    arr_tok = _make_raw_jwt(json.dumps(header).encode(), b"[1, 2, 3]", priv)
    with pytest.raises(ValueError, match="JSON object"):
        verify_id_token(arr_tok, jwks, "https://idp", "my-app", "n1", now=now)

    # OIDC aud/azp checks: multiple audiences require azp == expected_aud
    multi_no_azp = {**base_claims, "aud": ["my-app", "other-app"]}
    with pytest.raises(ValueError, match="azp"):
        verify_id_token(_make_jwt(header, multi_no_azp, priv), jwks, "https://idp", "my-app", "n1", now=now)

    multi_wrong_azp = {**base_claims, "aud": ["my-app", "other-app"], "azp": "other-app"}
    with pytest.raises(ValueError, match="azp"):
        verify_id_token(_make_jwt(header, multi_wrong_azp, priv), jwks, "https://idp", "my-app", "n1", now=now)

    multi_good_azp = {**base_claims, "aud": ["my-app", "other-app"], "azp": "my-app"}
    assert verify_id_token(_make_jwt(header, multi_good_azp, priv), jwks, "https://idp", "my-app", "n1", now=now)["azp"] == "my-app"

    # Single audience with mismatched azp MUST also fail
    single_wrong_azp = {**base_claims, "aud": "my-app", "azp": "evil-client"}
    with pytest.raises(ValueError, match="azp"):
        verify_id_token(_make_jwt(header, single_wrong_azp, priv), jwks, "https://idp", "my-app", "n1", now=now)

    # nbf & leeway
    future_nbf = {**base_claims, "nbf": now + 10}
    nbf_tok = _make_jwt(header, future_nbf, priv)
    with pytest.raises(ValueError, match="nbf"):
        verify_id_token(nbf_tok, jwks, "https://idp", "my-app", "n1", now=now)
    assert verify_id_token(nbf_tok, jwks, "https://idp", "my-app", "n1", now=now, leeway_seconds=15)["iss"] == "https://idp"

    # Negative leeway rejected
    with pytest.raises(ValueError, match="leeway_seconds"):
        verify_id_token(tok, jwks, "https://idp", "my-app", "n1", now=now, leeway_seconds=-1)

    # Wrong iss, nonce, aud, kid, expired, tampered
    with pytest.raises(ValueError, match="Issuer"):
        verify_id_token(tok, jwks, "https://other-idp", "my-app", "n1", now=now)
    with pytest.raises(ValueError, match="Nonce"):
        verify_id_token(tok, jwks, "https://idp", "my-app", "wrong-nonce", now=now)
    with pytest.raises(ValueError, match="Audience"):
        verify_id_token(tok, jwks, "https://idp", "other-app", "n1", now=now)
    with pytest.raises(ValueError, match="expired"):
        verify_id_token(tok, jwks, "https://idp", "my-app", "n1", now=now + 300)
    assert verify_id_token(tok, jwks, "https://idp", "my-app", "n1", now=now + 300, leeway_seconds=5)["iss"] == "https://idp"

    tampered = tok[:-1] + ("A" if tok[-1] != "A" else "B")
    with pytest.raises(InvalidSignature):
        verify_id_token(tampered, jwks, "https://idp", "my-app", "n1", now=now)

    with pytest.raises(ValueError, match="No matching signing key"):
        verify_id_token(
            _make_jwt({"alg": "RS256", "kid": "unknown-kid"}, base_claims, priv),
            jwks,
            "https://idp",
            "my-app",
            "n1",
            now=now,
        )

    # Duplicate kids rejected
    dup_jwks = {"keys": [_rsa_jwk(priv, "dup"), _rsa_jwk(priv2, "dup")]}
    with pytest.raises(ValueError, match="Duplicate kid"):
        select_key_from_jwks(dup_jwks, "dup")

    # Ambiguous JWKS when token omits kid rejected
    multi_jwks = {"keys": [_rsa_jwk(priv, "k1"), _rsa_jwk(priv2, "k2")]}
    with pytest.raises(ValueError, match="Ambiguous JWKS"):
        select_key_from_jwks(multi_jwks, None)

    # Weak RSA (< 2048) rejected
    weak_priv = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    with pytest.raises(ValueError, match="below minimum 2048"):
        jwk_to_rsa_public_key(_rsa_jwk(weak_priv, "weak"))
    with pytest.raises(ValueError, match="below minimum 2048"):
        verify_id_token(_make_jwt({"alg": "RS256"}, base_claims, weak_priv), weak_priv.public_key(), "https://idp", "my-app", "n1", now=now)

    # Missing n/e wrapped cleanly in ValueError
    with pytest.raises(ValueError, match="missing required RSA"):
        jwk_to_rsa_public_key({"kty": "RSA", "alg": "RS256"})

    # Invalid base64url characters rejected
    with pytest.raises(ValueError, match="base64url"):
        verify_id_token("bad+char.payload.sig", jwks, "https://idp", "my-app", "n1", now=now)
