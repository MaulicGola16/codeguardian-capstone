"""Signed internal tokens for agent-to-agent (A2A) calls.

The Orchestrator signs a short-lived token for each call with a shared secret
(A2A_SHARED_SECRET, from Key Vault in Azure). Each agent checks the signature, the
expiry, that the token is meant for it (``aud``) and that the caller is allowed
(``iss``, only "orchestrator" by default). In Azure, Microsoft Entra ID tokens from
managed identities can replace this with the same checks (Phase 12).

Token format: base64url(JSON claims) + "." + base64url(HMAC-SHA256 of the first part).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid

DEFAULT_TTL = 300
CLOCK_SKEW = 30


class TokenError(ValueError):
    """The token is missing, malformed, expired or not meant for this agent."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(secret: str, payload: str) -> str:
    return _b64(hmac.new(secret.encode(), payload.encode(), hashlib.sha256).digest())


def issue_token(
    secret: str,
    *,
    issuer: str,
    audience: str,
    scan_id: str | None = None,
    ttl: int = DEFAULT_TTL,
) -> str:
    if len(secret) < 32:
        raise ValueError("A2A_SHARED_SECRET must be at least 32 characters")
    now = int(time.time())
    claims = {
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "exp": now + ttl,
        "jti": uuid.uuid4().hex,
        "scan_id": scan_id,
    }
    payload = _b64(json.dumps(claims, separators=(",", ":")).encode())
    return f"{payload}.{_sign(secret, payload)}"


def verify_token(token: str, secret: str, *, audience: str, allowed_issuers: set[str]) -> dict:
    try:
        payload, signature = token.split(".")
    except ValueError as exc:
        raise TokenError("malformed token") from exc
    if not hmac.compare_digest(signature, _sign(secret, payload)):
        raise TokenError("bad signature")
    try:
        claims = json.loads(_unb64(payload))
    except ValueError as exc:
        raise TokenError("malformed claims") from exc
    now = time.time()
    if claims.get("exp", 0) + CLOCK_SKEW < now:
        raise TokenError("token expired")
    if claims.get("iat", 0) - CLOCK_SKEW > now:
        raise TokenError("token issued in the future")
    if claims.get("aud") != audience:
        raise TokenError("token is for another agent")
    if claims.get("iss") not in allowed_issuers:
        raise TokenError(f"caller {claims.get('iss')!r} may not call this agent")
    return claims
