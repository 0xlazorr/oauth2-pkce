"""Token exchange, refresh, and encrypted on-disk token persistence."""

import json
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _default_post_form(url: str, form: dict[str, str]) -> dict:
    encoded = urllib.parse.urlencode(form).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=encoded,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Token endpoint request failed ({type(exc).__name__})") from None


def exchange_code_for_tokens(
    token_endpoint: str,
    client_id: str,
    redirect_uri: str,
    code: str,
    code_verifier: str,
    post_fn: Callable[[str, dict[str, str]], dict] = _default_post_form,
) -> dict:
    resp = post_fn(
        token_endpoint,
        {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code": code,
            "code_verifier": code_verifier,
        },
    )
    if "access_token" not in resp or "id_token" not in resp:
        raise ValueError("Token response missing access_token or id_token")
    return resp


def refresh_tokens(
    token_endpoint: str,
    client_id: str,
    refresh_token: str,
    post_fn: Callable[[str, dict[str, str]], dict] = _default_post_form,
) -> dict:
    resp = post_fn(
        token_endpoint,
        {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": refresh_token,
        },
    )
    if "access_token" not in resp:
        raise ValueError("Refresh response missing access_token")
    return resp


def save_encrypted_tokens(path: str | Path, passphrase: str, tokens: dict) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = bytearray(hash_secret_raw(passphrase.encode("utf-8"), salt, 1, 8192, 1, 32, Type.ID))
    try:
        ct = AESGCM(bytes(key)).encrypt(nonce, json.dumps(tokens).encode("utf-8"), b"OAUTH2_TOK_V1" + salt)
    finally:
        for i in range(len(key)):
            key[i] = 0

    fd, tmp = tempfile.mkstemp(prefix=".tok_", dir=str(p.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(b"OAUTH2_TOK_V1" + salt + nonce + ct)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_encrypted_tokens(path: str | Path, passphrase: str) -> dict:
    raw = Path(path).read_bytes()
    if not raw.startswith(b"OAUTH2_TOK_V1") or len(raw) < 13 + 16 + 12 + 16:
        raise ValueError("Invalid encrypted token file")
    salt = raw[13:29]
    nonce = raw[29:41]
    ct = raw[41:]
    key = bytearray(hash_secret_raw(passphrase.encode("utf-8"), salt, 1, 8192, 1, 32, Type.ID))
    try:
        pt = AESGCM(bytes(key)).decrypt(nonce, ct, raw[:29])
        return json.loads(pt.decode("utf-8"))
    finally:
        for i in range(len(key)):
            key[i] = 0
