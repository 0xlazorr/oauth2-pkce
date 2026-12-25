"""OAuth2 PKCE client state machine and 127.0.0.1 loopback callback server."""

import hmac
import secrets
from enum import Enum, auto
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from pkce import build_auth_url, compute_challenge, generate_verifier

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


class OAuthState(Enum):
    IDLE = auto()
    AUTHORIZING = auto()
    CODE_RECEIVED = auto()
    AUTHENTICATED = auto()
    FAILED = auto()


OAUTH_TRANSITIONS: dict[OAuthState, frozenset[OAuthState]] = {
    OAuthState.IDLE: frozenset({OAuthState.AUTHORIZING}),
    OAuthState.AUTHORIZING: frozenset({OAuthState.CODE_RECEIVED, OAuthState.FAILED}),
    OAuthState.CODE_RECEIVED: frozenset({OAuthState.AUTHENTICATED, OAuthState.FAILED}),
    OAuthState.AUTHENTICATED: frozenset({OAuthState.AUTHENTICATED, OAuthState.FAILED}),
    OAuthState.FAILED: frozenset({OAuthState.AUTHORIZING}),
}


class OAuthPKCEFlow:
    def __init__(self, auth_endpoint: str, client_id: str, redirect_uri: str, scope: str = "openid profile") -> None:
        self.auth_endpoint = auth_endpoint
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.scope = scope
        self.fsm_state = OAuthState.IDLE
        self.state_param = ""
        self.nonce = ""
        self.code_verifier = ""
        self.auth_code = ""

    def _can_transition(self, target: OAuthState) -> bool:
        return target in OAUTH_TRANSITIONS[self.fsm_state]

    def _transition(self, target: OAuthState) -> None:
        if not self._can_transition(target):
            raise RuntimeError(f"Illegal OAuth FSM transition: {self.fsm_state} -> {target}")
        self.fsm_state = target

    def _clear_one_time_credentials(self) -> None:
        self.state_param = ""
        self.nonce = ""
        self.code_verifier = ""
        self.auth_code = ""

    def begin(self) -> str:
        if not self._can_transition(OAuthState.AUTHORIZING):
            raise RuntimeError(
                f"Illegal OAuth FSM transition: {self.fsm_state} -> {OAuthState.AUTHORIZING}"
            )
        new_state = secrets.token_urlsafe(24)
        new_nonce = secrets.token_urlsafe(24)
        new_verifier = generate_verifier(64)
        challenge = compute_challenge(new_verifier)
        url = build_auth_url(
            self.auth_endpoint,
            self.client_id,
            self.redirect_uri,
            self.scope,
            new_state,
            challenge,
            new_nonce,
        )
        self.state_param = new_state
        self.nonce = new_nonce
        self.code_verifier = new_verifier
        self.auth_code = ""
        self._transition(OAuthState.AUTHORIZING)
        return url

    def validate_callback(self, callback_query: str) -> str:
        if self.fsm_state != OAuthState.AUTHORIZING:
            raise RuntimeError("Callback received outside AUTHORIZING state")

        qs = parse_qs(callback_query.lstrip("?"), keep_blank_values=True)
        for param, values in qs.items():
            if len(values) > 1:
                self._clear_one_time_credentials()
                self._transition(OAuthState.FAILED)
                raise ValueError(f"Duplicate query parameter in callback: {param}")

        if "error" in qs:
            err = qs["error"][0]
            self._clear_one_time_credentials()
            self._transition(OAuthState.FAILED)
            raise ValueError(f"OAuth provider returned error: {err}")

        returned_state = qs.get("state", [""])[0]
        if not returned_state or not hmac.compare_digest(returned_state, self.state_param):
            self._clear_one_time_credentials()
            self._transition(OAuthState.FAILED)
            raise ValueError("CSRF check failed: OAuth state parameter mismatch")

        code = qs.get("code", [""])[0]
        if not code:
            self._clear_one_time_credentials()
            self._transition(OAuthState.FAILED)
            raise ValueError("Missing authorization code in callback")

        self.state_param = ""
        self.auth_code = code
        self._transition(OAuthState.CODE_RECEIVED)
        return code

    def mark_authenticated(self) -> None:
        self._transition(OAuthState.AUTHENTICATED)
        self._clear_one_time_credentials()

    def mark_failed(self) -> None:
        self._transition(OAuthState.FAILED)
        self._clear_one_time_credentials()


def receive_loopback_callback_once(flow: OAuthPKCEFlow, host: str = "127.0.0.1", port: int = 0) -> tuple[HTTPServer, dict]:
    """Create a loopback HTTP server bound to a loopback address that validates state on the configured callback path."""
    if host not in _LOOPBACK_HOSTS:
        raise ValueError(f"Refusing to bind OAuth loopback server to non-loopback host: {host!r}")

    expected_path = urlparse(flow.redirect_uri).path or "/"
    result: dict = {"code": None, "error": None}

    class CallbackHandler(BaseHTTPRequestHandler):
        def _send_text(self, status: int, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/favicon.ico" or parsed.path != expected_path:
                self._send_text(404, b"Not found.")
                return
            try:
                code = flow.validate_callback(parsed.query)
                result["code"] = code
                self._send_text(200, b"Login complete. You may close this tab.")
            except Exception as exc:
                result["error"] = str(exc)
                self._send_text(400, b"Login failed: invalid OAuth callback.")

        def log_message(self, format: str, *args) -> None:
            # Suppress request logging so authorization codes never leak to logs.
            return

    server = HTTPServer((host, port), CallbackHandler)
    return server, result
