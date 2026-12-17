"""Fail-Closed Twilio Webhook Signature Verification (Pure Stdlib).

Implements Twilio's official X-Twilio-Signature HMAC-SHA1 algorithm with a
strict fail-closed policy: empty auth token, empty URL, or missing signature
always returns False so misconfigured deployments can never silently bypass auth.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from collections.abc import Mapping

MAX_WEBHOOK_BODY_BYTES = 65_536


def compute_twilio_signature(
    auth_token: str,
    url: str,
    params: Mapping[str, str] | None = None,
) -> str:
    """Compute official Twilio Base64(HMAC-SHA1(auth_token, url + sorted(k+v)))."""
    if not auth_token or not auth_token.strip():
        raise ValueError("auth_token must be non-empty")
    if not url or not url.strip():
        raise ValueError("url must be non-empty")

    payload = url
    if params:
        for key in sorted(params.keys()):
            payload += f"{key}{params[key]}"

    digest = hmac.new(
        auth_token.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha1,
    ).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_twilio_signature(
    auth_token: str,
    url: str,
    params: Mapping[str, str] | None,
    provided_signature: str,
) -> bool:
    """Verify X-Twilio-Signature in constant time (strict fail-closed).

    Returns False immediately if auth_token, url, or provided_signature is empty.
    """
    if not isinstance(auth_token, str) or not auth_token.strip():
        return False
    if not isinstance(url, str) or not url.strip():
        return False
    if not isinstance(provided_signature, str) or not provided_signature.strip():
        return False

    expected = compute_twilio_signature(auth_token=auth_token, url=url, params=params)
    return hmac.compare_digest(expected, provided_signature.strip())


def validate_webhook_payload_size(
    body_bytes: bytes,
    max_bytes: int = MAX_WEBHOOK_BODY_BYTES,
) -> bool:
    """Return True iff raw webhook body length is within the bounded byte ceiling."""
    if max_bytes <= 0:
        return False
    return len(body_bytes) <= max_bytes
