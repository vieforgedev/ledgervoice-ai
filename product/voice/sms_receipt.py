"""Twilio SMS Receipt Dispatcher & In-Memory Live Dashboard Event Hub.

Sends concise English IRS-formatted SMS audit receipts via Twilio's official
REST API using httpx (zero bulky SDK required), with strict E.164 validation,
fail-safe dry-run mode when credentials are unset, and zero credential leaks.
"""

from __future__ import annotations

import asyncio
import os
import re
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx

from product.core.models import VoiceLedgerEntry, format_money_for_speech
from product.core.us_audit_rules import USAuditVerdict
from product.core.voice_policy import sanitize_for_tts

_E164_RE = re.compile(r"^\+[1-9]\d{7,14}$")
_PLACEHOLDER_SID_PREFIXES = ("AC00000000000000000000000000000000",)
MAX_SMS_CHARS = 320


def is_valid_e164(phone: str) -> bool:
    """Return True iff phone is a strict E.164 number such as +14155550199."""
    return bool(_E164_RE.fullmatch(phone.strip()))


@dataclass(frozen=True, slots=True)
class TwilioSMSConfig:
    """Runtime Twilio SMS configuration (never leaks auth_token in repr/logs)."""

    account_sid: str = ""
    auth_token: str = ""
    from_number: str = ""
    enabled: bool = True

    @property
    def is_ready(self) -> bool:
        sid = self.account_sid.strip()
        token = self.auth_token.strip()
        if not self.enabled or not sid or not token:
            return False
        if sid in _PLACEHOLDER_SID_PREFIXES or not sid.startswith("AC"):
            return False
        return is_valid_e164(self.from_number)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> TwilioSMSConfig:
        src = env if env is not None else os.environ
        enabled_raw = str(src.get("LEDGERVOICE_SMS_ENABLED", "1")).strip().lower()
        return cls(
            account_sid=str(src.get("TWILIO_ACCOUNT_SID", "")).strip(),
            auth_token=str(src.get("TWILIO_AUTH_TOKEN", "")).strip(),
            from_number=str(src.get("TWILIO_PHONE_NUMBER", "")).strip(),
            enabled=enabled_raw not in {"0", "false", "no", "off"},
        )


@dataclass(frozen=True, slots=True)
class SMSDispatchResult:
    """Result of dispatching (or dry-running) a post-confirmation SMS receipt."""

    sent: bool
    mode: str
    to_number: str
    body: str
    message_sid: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "sent": self.sent,
            "mode": self.mode,
            "to_number": self.to_number,
            "body": self.body,
            "message_sid": self.message_sid,
            "detail": self.detail,
        }


def format_sms_receipt(
    *,
    record_id: int,
    entry: VoiceLedgerEntry,
    verdict: USAuditVerdict,
    short_hash: str,
) -> str:
    """Build a concise English IRS-ready SMS audit receipt (<= 320 chars)."""
    amount_txt = format_money_for_speech(verdict.computed_total_minor, entry.currency)
    parts = [
        f"LedgerVoice AI Entry {record_id} LOCKED",
        f"{entry.entry_type.upper()}: {entry.merchant} ({amount_txt})",
        f"IRS: {verdict.schedule_c_category}",
    ]
    if verdict.w9_required:
        ytd_txt = format_money_for_speech(verdict.projected_1099_ytd_minor, "USD")
        parts.append(f"1099-NEC ALERT: {ytd_txt} YTD - collect Form W-9")
    parts.append(f"SHA256:{short_hash[:8]}")
    return sanitize_for_tts(" - ".join(parts), max_chars=MAX_SMS_CHARS)


class TwilioSMSDispatcher:
    """Non-blocking Twilio REST SMS receipt client with fail-safe dry-run."""

    def __init__(
        self,
        config: TwilioSMSConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_s: float = 4.0,
    ) -> None:
        self.config = config or TwilioSMSConfig.from_env()
        self._transport = transport
        self._timeout_s = max(1.0, min(10.0, float(timeout_s)))

    async def send_receipt(
        self,
        *,
        to_number: str,
        record_id: int,
        entry: VoiceLedgerEntry,
        verdict: USAuditVerdict,
        short_hash: str,
    ) -> SMSDispatchResult:
        """Send an audit receipt SMS via Twilio REST API or return a safe dry-run receipt."""
        body = format_sms_receipt(
            record_id=record_id,
            entry=entry,
            verdict=verdict,
            short_hash=short_hash,
        )
        target = to_number.strip()
        if not is_valid_e164(target):
            return SMSDispatchResult(
                sent=False,
                mode="skipped_invalid_to",
                to_number=target,
                body=body,
                detail="Destination is not a valid E.164 phone number",
            )
        if not self.config.is_ready:
            return SMSDispatchResult(
                sent=False,
                mode="dry_run",
                to_number=target,
                body=body,
                detail="Twilio SMS credentials unset or SMS disabled; receipt logged locally",
            )

        url = f"https://api.twilio.com/2010-04-01/Accounts/{self.config.account_sid}/Messages.json"
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self._timeout_s),
                transport=self._transport,
            ) as client:
                resp = await client.post(
                    url,
                    auth=(self.config.account_sid, self.config.auth_token),
                    data={
                        "To": target,
                        "From": self.config.from_number,
                        "Body": body,
                    },
                )
            if 200 <= resp.status_code < 300:
                payload = resp.json() if resp.content else {}
                sid = str(payload.get("sid", "")) if isinstance(payload, Mapping) else ""
                return SMSDispatchResult(
                    sent=True,
                    mode="twilio_live",
                    to_number=target,
                    body=body,
                    message_sid=sid,
                    detail=f"HTTP {resp.status_code}",
                )
            return SMSDispatchResult(
                sent=False,
                mode="twilio_error",
                to_number=target,
                body=body,
                detail=f"Twilio API returned HTTP {resp.status_code}",
            )
        except httpx.HTTPError as exc:
            return SMSDispatchResult(
                sent=False,
                mode="twilio_error",
                to_number=target,
                body=body,
                detail=f"Transport error: {type(exc).__name__}",
            )


class LiveEventHub:
    """In-memory bounded pub-sub hub broadcasting live call/audit events to dashboard clients."""

    def __init__(self, history_size: int = 60) -> None:
        self._history: deque[dict[str, Any]] = deque(maxlen=max(10, history_size))
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=100)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(queue)

    def recent_events(self) -> list[dict[str, Any]]:
        return list(self._history)

    async def publish(self, event_type: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        event = {
            "type": event_type,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            **dict(payload),
        }
        self._history.append(event)
        stale: list[asyncio.Queue[dict[str, Any]]] = []
        for queue in tuple(self._subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                stale.append(queue)
        for queue in stale:
            self._subscribers.discard(queue)
        return event
