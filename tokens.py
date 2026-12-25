"""Token exchange, refresh, and encrypted on-disk token persistence."""

import json
import os
import struct
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_ARGON2_TIME_COST = 3
DEFAULT_ARGON2_MEMORY_COST = 65536
DEFAULT_ARGON2_PARALLELISM = 1

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_MAGIC_V1 = b"OAUTH2_TOK_V1"
_MAGIC_V2 = b"OAUTH2_TOK_V2"
_KDF_PARAMS_STRUCT = struct.Struct(">III")


def _validate_token_endpoint_url(url: str, *, allow_loopback_http: bool = False) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme == "https":
        if not parsed.netloc:
            raise ValueError("Token endpoint URL must include a host")
        return
    if allow_loopback_http and parsed.scheme == "http" and parsed.hostname in _LOOPBACK_HOSTS:
        return
    raise ValueError("Token endpoint URL must use https://")


def _default_post_form(
    url: str,
    form: dict[str, str],
    *,
    allow_loopback_http: bool = False,
) -> dict:
    _validate_token_endpoint_url(url, allow_loopback_http=allow_loopback_http)
    encoded = urllib.parse.urlencode(form).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=encoded,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Token endpoint request failed ({type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise ValueError("Token endpoint response must be a JSON object")
    return data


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
    if not isinstance(resp, dict) or "access_token" not in resp or "id_token" not in resp:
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
    if not isinstance(resp, dict) or "access_token" not in resp:
        raise ValueError("Refresh response missing access_token")
    return resp


def _validate_kdf_params(time_cost: int, memory_cost: int, parallelism: int) -> None:
    if not (1 <= time_cost <= 32):
        raise ValueError("Argon2 time_cost out of safe bounds (1..32)")
    if not (8192 <= memory_cost <= 1048576):
        raise ValueError("Argon2 memory_cost out of safe bounds (8192..1048576 KiB)")
    if not (1 <= parallelism <= 16):
        raise ValueError("Argon2 parallelism out of safe bounds (1..16)")


def save_encrypted_tokens(
    path: str | Path,
    passphrase: str,
    tokens: dict,
    *,
    time_cost: int = DEFAULT_ARGON2_TIME_COST,
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
    parallelism: int = DEFAULT_ARGON2_PARALLELISM,
) -> None:
    _validate_kdf_params(time_cost, memory_cost, parallelism)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    header = _MAGIC_V2 + _KDF_PARAMS_STRUCT.pack(time_cost, memory_cost, parallelism) + salt
    pass_buf = bytearray(passphrase.encode("utf-8"))
    key = bytearray()
    try:
        key = bytearray(
            hash_secret_raw(bytes(pass_buf), salt, time_cost, memory_cost, parallelism, 32, Type.ID)
        )
        ct = AESGCM(bytes(key)).encrypt(nonce, json.dumps(tokens).encode("utf-8"), header)
    finally:
        for i in range(len(pass_buf)):
            pass_buf[i] = 0
        for i in range(len(key)):
            key[i] = 0

    fd, tmp = tempfile.mkstemp(prefix=".tok_", dir=str(p.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(header + nonce + ct)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_encrypted_tokens(path: str | Path, passphrase: str) -> dict:
    raw = Path(path).read_bytes()
    if raw.startswith(_MAGIC_V2):
        header_len = len(_MAGIC_V2) + _KDF_PARAMS_STRUCT.size + 16
        if len(raw) < header_len + 12 + 16:
            raise ValueError("Invalid encrypted token file")
        kdf_off = len(_MAGIC_V2)
        time_cost, memory_cost, parallelism = _KDF_PARAMS_STRUCT.unpack_from(raw, kdf_off)
        _validate_kdf_params(time_cost, memory_cost, parallelism)
        salt = raw[kdf_off + _KDF_PARAMS_STRUCT.size : header_len]
        aad = raw[:header_len]
        nonce = raw[header_len : header_len + 12]
        ct = raw[header_len + 12 :]
    elif raw.startswith(_MAGIC_V1):
        header_len = len(_MAGIC_V1) + 16
        if len(raw) < header_len + 12 + 16:
            raise ValueError("Invalid encrypted token file")
        time_cost, memory_cost, parallelism = 1, 8192, 1
        salt = raw[len(_MAGIC_V1) : header_len]
        aad = raw[:header_len]
        nonce = raw[header_len : header_len + 12]
        ct = raw[header_len + 12 :]
    else:
        raise ValueError("Invalid encrypted token file")

    pass_buf = bytearray(passphrase.encode("utf-8"))
    key = bytearray()
    try:
        key = bytearray(
            hash_secret_raw(bytes(pass_buf), salt, time_cost, memory_cost, parallelism, 32, Type.ID)
        )
        pt = AESGCM(bytes(key)).decrypt(nonce, ct, aad)
        data = json.loads(pt.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Decrypted token payload must be a JSON object")
        return data
    finally:
        for i in range(len(pass_buf)):
            pass_buf[i] = 0
        for i in range(len(key)):
            key[i] = 0
