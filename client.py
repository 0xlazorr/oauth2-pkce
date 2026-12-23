"""OAuth2 PKCE client state machine and 127.0.0.1 loopback callback server."""

import hmac
import secrets
from enum import Enum, auto
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from pkce import build_auth_url, compute_challenge, generate_verifier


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

    def _transition(self, target: OAuthState) -> None:
        if target not in OAUTH_TRANSITIONS[self.fsm_state]:
            raise RuntimeError(f"Illegal OAuth FSM transition: {self.fsm_state} -> {target}")
        self.fsm_state = target

    def begin(self) -> str:
        self.state_param = secrets.token_urlsafe(24)
        self.nonce = secrets.token_urlsafe(24)
        self.code_verifier = generate_verifier(64)
        challenge = compute_challenge(self.code_verifier)
        self._transition(OAuthState.AUTHORIZING)
        return build_auth_url(
            self.auth_endpoint,
            self.client_id,
            self.redirect_uri,
            self.scope,
            self.state_param,
            challenge,
            self.nonce,
        )

    def validate_callback(self, callback_query: str) -> str:
        if self.fsm_state != OAuthState.AUTHORIZING:
            raise RuntimeError("Callback received outside AUTHORIZING state")
        qs = parse_qs(callback_query.lstrip("?"))
        if "error" in qs:
            self._transition(OAuthState.FAILED)
            raise ValueError(f"OAuth provider returned error: {qs['error'][0]}")

        returned_state = qs.get("state", [""])[0]
        if not returned_state or not hmac.compare_digest(returned_state, self.state_param):
            self._transition(OAuthState.FAILED)
            raise ValueError("CSRF check failed: OAuth state parameter mismatch")

        code = qs.get("code", [""])[0]
        if not code:
            self._transition(OAuthState.FAILED)
            raise ValueError("Missing authorization code in callback")

        self.auth_code = code
        self._transition(OAuthState.CODE_RECEIVED)
        return code

    def mark_authenticated(self) -> None:
        self._transition(OAuthState.AUTHENTICATED)


def receive_loopback_callback_once(flow: OAuthPKCEFlow, host: str = "127.0.0.1", port: int = 0) -> tuple[HTTPServer, dict]:
    """Create a loopback HTTP server bound to 127.0.0.1 that validates state on /callback."""
    result: dict = {"code": None, "error": None}

    class CallbackHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            try:
                code = flow.validate_callback(parsed.query)
                result["code"] = code
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"Login complete. You may close this tab.")
            except Exception as exc:
                result["error"] = str(exc)
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"Login failed: invalid OAuth callback.")

        def log_message(self, format: str, *args) -> None:
            # Suppress request logging so authorization codes never leak to logs.
            return

    server = HTTPServer((host, port), CallbackHandler)
    return server, result
