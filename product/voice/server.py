"""Live FastAPI Twilio ConversationRelay Server & Real-Time Web Dashboard Backend.

Exposes:
  - GET  /health                         Readiness & SHA-256 chain health probe
  - POST /twiml                          Fail-closed X-Twilio-Signature ConversationRelay TwiML
  - WS   /ws/twilio                      Live Twilio ConversationRelay WebSocket (with barge-in)
  - WS   /ws/dashboard                   Real-time event feed for the OLED web verification UI
  - GET  /api/overview                   KPIs, 2026 1099-NEC tracker, SHA-256 ledger & live sessions
  - GET  /api/twiml-preview              Read-only TwiML diagnostic preview
  - POST /api/simulator/turn             Interactive trilingual browser call simulator
  - POST /api/sessions/{sid}/confirm     1-tap web verification confirm (+ live call & SMS sync)
  - POST /api/sessions/{sid}/cancel      1-tap web verification discard
  - GET  / & /static/*                   OLED Dark web dashboard (zero inline scripts/styles)
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from product.core.call_session import CallLedgerStore
from product.core.twilio_security import (
    sign_ws_relay_token,
    validate_webhook_payload_size,
    verify_twilio_signature,
    verify_ws_relay_token,
)
from product.core.us_audit_rules import (
    SUPPORTED_VOICE_LANGUAGES,
    detect_bec_bank_change,
    parse_spoken_entry_deterministic,
)
from product.core.us_market_utils import redact_sensitive_pii
from product.core.voice_policy import (
    DEFAULT_MAX_TTS_CHARS,
    DEFAULT_VOICE_TIMEOUT_S,
    detect_voice_prompt_injection,
    is_ambient_noise_prompt,
    is_short_noise_interrupt,
)
from product.voice.llm_adapter import LLMConfig, LowLatencyVoiceExtractor
from product.voice.relay_protocol import (
    _CANCEL_WORDS,
    _CONFIRM_WORDS,
    DEFAULT_VI_TTS_PROVIDER,
    DEFAULT_VI_TTS_VOICE,
    ConversationRelaySession,
    build_conversation_relay_twiml,
    build_fallback_relay_twiml,
    detect_voice_query,
    detect_w9_intent,
    extract_midcall_amount_correction,
    extract_midcall_payment_correction,
    extract_partial_merchant_slot,
    is_goodbye_intent,
    is_help_or_greeting,
    is_remove_last_intent,
    is_repeat_intent,
    is_undo_last_confirmed_intent,
    stream_text_frames,
    validate_vi_tts_voice,
)
from product.voice.sms_receipt import (
    LiveEventHub,
    TwilioSMSConfig,
    TwilioSMSDispatcher,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
WEB_DIR = REPO_ROOT / "web"

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "connect-src 'self' ws: wss:; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


def load_dotenv_file(dotenv_path: Path) -> dict[str, str]:
    """Read key=value pairs from a local .env file without external dependencies."""
    parsed: dict[str, str] = {}
    if not dotenv_path.is_file():
        return parsed
    for raw_line in dotenv_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        k = key.strip()
        v = val.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in {"'", '"'}:
            v = v[1:-1]
        if k:
            parsed[k] = v
    return parsed


def _build_runtime_env(env_override: Mapping[str, str] | None = None) -> dict[str, str]:
    if env_override is not None:
        return {str(k): str(v) for k, v in env_override.items()}
    merged = load_dotenv_file(REPO_ROOT / ".env")
    for k, v in os.environ.items():
        merged[k] = v
    return merged


def _http_to_ws_url(base_url: str, ws_path: str = "/ws/twilio") -> str:
    clean = base_url.strip().rstrip("/")
    parsed = urlsplit(clean)
    scheme = parsed.scheme.lower()
    if scheme == "https":
        ws_scheme = "wss"
    elif scheme == "http" and (parsed.hostname in {"127.0.0.1", "localhost"}):
        ws_scheme = "ws"
    elif scheme in {"wss", "ws"}:
        ws_scheme = scheme
    else:
        ws_scheme = "wss"
    host = parsed.netloc
    if not host:
        return f"wss://ledgervoice-ai.onrender.com{ws_path}"
    return f"{ws_scheme}://{host}{ws_path}"


def _candidate_webhook_urls(request: Request, public_base_url: str) -> list[str]:
    path = request.url.path
    query = f"?{request.url.query}" if request.url.query else ""
    candidates: list[str] = []

    if public_base_url.strip():
        candidates.append(f"{public_base_url.strip().rstrip('/')}{path}{query}")

    fwd_proto = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip()
    fwd_host = (
        request.headers.get("x-forwarded-host", "").split(",", 1)[0].strip()
        or request.headers.get("host", "").strip()
    )
    if fwd_proto and fwd_host:
        candidates.append(f"{fwd_proto}://{fwd_host}{path}{query}")

    raw_url = str(request.url)
    if raw_url not in candidates:
        candidates.append(raw_url)
    return candidates


def _resolve_public_base_url(request: Request, configured_base_url: str) -> str:
    if configured_base_url.strip():
        return configured_base_url.strip().rstrip("/")
    fwd_proto = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip() or request.url.scheme
    fwd_host = (
        request.headers.get("x-forwarded-host", "").split(",", 1)[0].strip()
        or request.headers.get("host", "").strip()
        or request.url.netloc
    )
    return f"{fwd_proto}://{fwd_host}".rstrip("/")


class SimulatorTurnRequest(BaseModel):
    call_sid: str = Field(default="CA_BROWSER_DEMO_001", min_length=3, max_length=64)
    action: str = Field(default="prompt", pattern=r"^(prompt|dtmf|interrupt|reset)$")
    text: str = Field(default="", max_length=600)
    digit: str = Field(default="", max_length=2)
    lang: str = Field(default="en-US", max_length=12)
    caller_phone: str = Field(default="+15550100199", max_length=24)


class VendorW9Request(BaseModel):
    merchant: str = Field(min_length=1, max_length=80)
    has_w9: bool = True


DEFAULT_MAX_SESSIONS = 128
DEFAULT_SESSION_TTL_S = 3600.0


@dataclass
class ServerRuntime:
    """Mutable runtime container injected cleanly into the FastAPI app state."""

    store: CallLedgerStore
    extractor: LowLatencyVoiceExtractor
    sms: TwilioSMSDispatcher
    hub: LiveEventHub
    twilio_auth_token: str
    twilio_phone_number: str
    public_base_url: str
    vi_tts_provider: str = DEFAULT_VI_TTS_PROVIDER
    vi_tts_voice: str = DEFAULT_VI_TTS_VOICE
    us_timezone: str = "America/New_York"
    state_code: str = ""
    ws_ping_interval_s: int = 25
    max_tts_chars: int = DEFAULT_MAX_TTS_CHARS
    turn_timeout_s: float = DEFAULT_VOICE_TIMEOUT_S
    prompt_coalesce_s: float = 0.0
    max_sessions: int = DEFAULT_MAX_SESSIONS
    session_ttl_s: float = DEFAULT_SESSION_TTL_S
    sessions: dict[str, ConversationRelaySession] = field(default_factory=dict)
    session_last_seen: dict[str, float] = field(default_factory=dict)
    live_sockets: dict[str, WebSocket] = field(default_factory=dict)

    def _prune_sessions(self, *, now: float) -> None:
        """Evict expired and LRU non-live sessions to keep memory strictly bounded."""
        if self.session_ttl_s > 0:
            expired = [
                sid
                for sid, ts in list(self.session_last_seen.items())
                if (now - ts) > self.session_ttl_s and sid not in self.live_sockets
            ]
            for sid in expired:
                self.sessions.pop(sid, None)
                self.session_last_seen.pop(sid, None)

        cap = max(1, int(self.max_sessions))
        while len(self.sessions) >= cap:
            evictable = [sid for sid in self.sessions if sid not in self.live_sockets]
            if not evictable:
                break
            oldest_sid = min(evictable, key=lambda s: self.session_last_seen.get(s, 0.0))
            self.sessions.pop(oldest_sid, None)
            self.session_last_seen.pop(oldest_sid, None)

    def get_or_create_session(
        self,
        call_sid: str,
        *,
        caller_phone: str = "",
        active_lang: str = "en-US",
    ) -> ConversationRelaySession:
        sid = call_sid.strip() or "CA_BROWSER_DEMO_001"
        now = time.monotonic()
        session = self.sessions.get(sid)
        if session is None:
            self._prune_sessions(now=now)
            norm_lang = active_lang if active_lang in SUPPORTED_VOICE_LANGUAGES else "en-US"
            session = ConversationRelaySession(
                store=self.store,
                call_sid=sid,
                session_id=f"VX_{sid[-10:]}",
                caller_phone=caller_phone.strip(),
                active_lang=norm_lang,
                timeout_s=self.turn_timeout_s,
                us_timezone=self.us_timezone,
                state_code=self.state_code,
            )
            self.sessions[sid] = session
        elif caller_phone.strip() and not session.caller_phone:
            session.caller_phone = caller_phone.strip()
        self.session_last_seen[sid] = now
        return session

    def overview_payload(self, *, caller_filter: str = "") -> dict[str, Any]:
        metrics = self.store.summary_metrics()
        raw_entries = self.store.list_recent_entries(limit=30, caller_filter=caller_filter)
        entries = [
            {**entry, "caller_phone": _mask_optional_phone(str(entry.get("caller_phone", "")))}
            for entry in raw_entries
        ]
        sessions_list = [_public_snapshot(s) for s in self.sessions.values()]
        pending_sessions = [s for s in sessions_list if s["pending_entry"] is not None]
        hotline_display, hotline_e164 = _format_us_hotline(self.twilio_phone_number)
        return {
            "metrics": metrics,
            "entries": entries,
            "caller_filter": caller_filter,
            "active_sessions": sessions_list,
            "pending_sessions": pending_sessions,
            "recent_events": self.hub.recent_events()[-25:],
            "config_status": {
                "twilio_webhook_locked": bool(self.twilio_auth_token.strip()),
                "twilio_sms_ready": self.sms.config.is_ready,
                "twilio_phone_masked": _mask_phone(self.twilio_phone_number),
                "twilio_hotline_display": hotline_display,
                "twilio_hotline_e164": hotline_e164,
                "llm_provider": self.extractor.config.provider,
                "llm_model": self.extractor.config.model or "deterministic-zero-trust",
                "llm_fallback_provider": (
                    self.extractor.config.fallback.provider
                    if self.extractor.config.fallback and self.extractor.config.fallback.is_remote_enabled
                    else "none"
                ),
                "llm_thinking_budget": self.extractor.config.thinking_budget,
                "llm_primary_timeout_s": self.extractor.config.primary_timeout_s,
                "vi_tts_provider": self.vi_tts_provider,
                "vi_tts_voice": self.vi_tts_voice,
                "us_timezone": self.us_timezone,
                "ws_ping_interval_s": self.ws_ping_interval_s,
                "public_base_url": self.public_base_url or "local-dev",
                "live_calls_count": len(self.live_sockets),
            },
        }


def _mask_phone(phone: str) -> str:
    clean = phone.strip()
    if len(clean) < 6:
        return "not-configured"
    if clean in {"+15550100000", "+18885550100"}:
        return "demo-placeholder (+1-555)"
    return f"{clean[:4]}***{clean[-4:]}"


def _mask_optional_phone(phone: str) -> str:
    clean = phone.strip()
    if not clean:
        return ""
    return _mask_phone(clean)


def _format_us_hotline(phone: str) -> tuple[str, str]:
    clean = phone.strip()
    if clean in {"", "+15550100000", "+18885550100"}:
        return "", ""
    digits = "".join(ch for ch in clean if ch.isdigit())
    if len(digits) == 11 and digits.startswith("1"):
        area, exch, line = digits[1:4], digits[4:7], digits[7:11]
        if area == "555" or exch == "555":
            return "", ""
        return f"+1 ({area}) {exch}-{line}", f"+{digits}"
    return "", ""


def _mask_entry_dict(entry_dict: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(entry_dict)
    out["caller_phone"] = _mask_optional_phone(str(out.get("caller_phone", "")))
    return out


def _public_snapshot(session: ConversationRelaySession) -> dict[str, Any]:
    snap = session.snapshot()
    snap["caller_phone"] = _mask_optional_phone(str(snap.get("caller_phone", "")))
    if isinstance(snap.get("pending_entry"), Mapping):
        snap["pending_entry"] = _mask_entry_dict(snap["pending_entry"])
    raw_items = snap.get("pending_items")
    if isinstance(raw_items, list):
        masked_items: list[dict[str, Any]] = []
        for item in raw_items:
            if isinstance(item, Mapping):
                item_copy = dict(item)
                if isinstance(item_copy.get("entry"), Mapping):
                    item_copy["entry"] = _mask_entry_dict(item_copy["entry"])
                masked_items.append(item_copy)
        snap["pending_items"] = masked_items
    return snap


async def _send_frames_to_live_call(runtime: ServerRuntime, call_sid: str, frames: list[dict[str, Any]]) -> None:
    ws = runtime.live_sockets.get(call_sid)
    if ws is None:
        return
    for frame in frames:
        try:
            await ws.send_json(frame)
        except Exception:
            runtime.live_sockets.pop(call_sid, None)
            break


async def _finalize_commit_side_effects(
    runtime: ServerRuntime,
    session: ConversationRelaySession,
    commit_result: dict[str, Any],
    *,
    via: str,
) -> dict[str, Any] | None:
    status = str(commit_result.get("status", ""))
    sms_dict: dict[str, Any] | None = None
    if status == "CONFIRMED" and commit_result.get("created"):
        entry = commit_result["entry"]
        verdict = commit_result["verdict"]
        rec_id = int(commit_result["record_id"])
        short_hash = str(commit_result["short_hash"])
        if session.caller_phone:
            sms_res = await runtime.sms.send_receipt(
                to_number=session.caller_phone,
                record_id=rec_id,
                entry=entry,
                verdict=verdict,
                short_hash=short_hash,
            )
            sms_dict = sms_res.to_dict()
            sms_dict["to_number"] = _mask_optional_phone(str(sms_dict.get("to_number", "")))
        await runtime.hub.publish(
            "entry_confirmed",
            {
                "call_sid": session.call_sid,
                "via": via,
                "record_id": rec_id,
                "short_hash": short_hash,
                "merchant": entry.merchant,
                "verified_total_minor": verdict.computed_total_minor,
                "currency": entry.currency,
                "schedule_c_category": verdict.schedule_c_category,
                "w9_required": verdict.w9_required,
                "sms_receipt": sms_dict,
            },
        )
    elif status == "BLOCKED_FRAUD":
        await runtime.hub.publish(
            "fraud_blocked",
            {"call_sid": session.call_sid, "via": via, "reason": "high_risk_voice_confirm_denied"},
        )
    return sms_dict


async def _process_prompt_async(
    runtime: ServerRuntime,
    session: ConversationRelaySession,
    message: Mapping[str, Any],
    *,
    on_stream_ack: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run one prompt turn using LowLatencyVoiceExtractor + deterministic zero-trust audit."""
    started = time.monotonic()
    raw_transcript = str(message.get("voicePrompt", "")).strip()
    transcript, pii_labels = redact_sensitive_pii(raw_transcript)
    session.last_pii_redacted = pii_labels
    clean_message = dict(message)
    clean_message["voicePrompt"] = transcript
    incoming_lang = str(message.get("lang", "")).strip()
    if incoming_lang in {"vi", "vi-VN"}:
        session.active_lang = "vi-VN"
    elif incoming_lang in {"es", "es-US", "es-MX"} and session.active_lang != "vi-VN":
        session.active_lang = "es-US"

    if not transcript:
        return [], {"source": "empty", "latency_ms": 0.0}

    if is_ambient_noise_prompt(transcript):
        session.record_ignored_noise_prompt(transcript)
        return [], {
            "source": "ignored_ambient_noise",
            "latency_ms": round((time.monotonic() - started) * 1000.0, 2),
            "active_lang": session.active_lang,
        }

    low = transcript.lower().strip(" .!?")

    # Fast-path deterministic intents: injection shield FIRST, then BEC, lang switch, repeat,
    # mid-call fixes (amount/payment/remove), confirm/cancel, W-9, undo, goodbye, help, voice query
    is_injection = detect_voice_prompt_injection(transcript) is not None
    is_lang_switch = (not is_injection) and (
        any(k in low for k in ("tiếng việt", "vietnamese", "nói tiếng việt"))
        or any(k in low for k in ("español", "spanish", "en español"))
        or "switch to english" in low
        or "back to english" in low
    )
    is_repeat = (not is_injection) and is_repeat_intent(transcript)
    is_bec = (not is_injection) and detect_bec_bank_change(transcript)
    has_pending = bool(session.pending_queue)
    is_midcall_fix = (
        (not is_injection)
        and (not is_bec)
        and has_pending
        and extract_midcall_amount_correction(transcript) is not None
    )
    is_payment_fix = (
        (not is_injection)
        and (not is_bec)
        and (not is_midcall_fix)
        and has_pending
        and extract_midcall_payment_correction(transcript) is not None
    )
    is_remove_last = (
        (not is_injection)
        and (not is_bec)
        and has_pending
        and is_remove_last_intent(transcript)
    )
    is_pending_action = has_pending and (
        low in _CONFIRM_WORDS
        or any(low.startswith(w + " ") for w in _CONFIRM_WORDS)
        or low in _CANCEL_WORDS
        or any(low.startswith(w + " ") for w in _CANCEL_WORDS)
    )
    is_w9_cmd = (not is_injection) and (not is_bec) and detect_w9_intent(transcript) is not None
    is_undo = (not is_injection) and (not is_bec) and is_undo_last_confirmed_intent(transcript)
    is_goodbye = (not is_injection) and (not is_bec) and is_goodbye_intent(transcript)
    is_help = (not is_injection) and (not is_bec) and (not is_pending_action) and is_help_or_greeting(transcript)
    is_query = (
        (not is_injection)
        and (not is_bec)
        and (not is_midcall_fix)
        and (not is_payment_fix)
        and (not is_pending_action)
        and (not is_w9_cmd)
        and detect_voice_query(transcript) is not None
    )

    if (
        is_lang_switch
        or is_repeat
        or is_injection
        or is_bec
        or is_midcall_fix
        or is_payment_fix
        or is_remove_last
        or is_pending_action
        or is_w9_cmd
        or is_undo
        or is_goodbye
        or is_help
        or is_query
    ):
        session.last_commit_result = None
        bec_verdict_dict: dict[str, Any] | None = None
        bec_entry_dict: dict[str, Any] | None = None
        if is_bec:
            session.active_generation_id += 1
            session.turn_counter += 1
            bec_turn_id = str(message.get("turnId", "")).strip() or f"turn-{session.turn_counter:04d}"
            session.transcript_log.append(
                {"event": "prompt", "turn_id": bec_turn_id, "lang": session.active_lang, "text": transcript}
            )
            session.record_user_turn(transcript)
            parsed_bec = parse_spoken_entry_deterministic(
                transcript,
                call_sid=session.call_sid or "CA_SIMULATED_001",
                turn_id=bec_turn_id,
                default_merchant=session.default_merchant,
                has_w9_on_file=session.has_w9_on_file,
                caller_phone=session.caller_phone,
            )
            if parsed_bec is not None:
                entry_bec, ctx_bec = parsed_bec
                verdict_bec, frames = session.audit_and_stage_entry(entry_bec, ctx_bec)
                bec_verdict_dict = verdict_bec.to_dict()
                bec_entry_dict = _mask_entry_dict(entry_bec.to_dict())
            else:
                frames = session.handle_message(clean_message)
                bec_verdict_dict = {
                    "verdict": "REJECT_FRAUD",
                    "risk_score": 65,
                    "findings": [{"code": "BEC_BANK_CHANGE_SIGNAL", "severity": "CRITICAL"}],
                }
        else:
            frames = session.handle_message(clean_message)
        latency_ms = round((time.monotonic() - started) * 1000.0, 2)
        sms_dict: dict[str, Any] | None = None
        if session.last_commit_result is not None:
            sms_dict = await _finalize_commit_side_effects(
                runtime,
                session,
                session.last_commit_result,
                via="voice_prompt",
            )
        if is_injection:
            source_label = "blocked_injection"
        elif is_bec:
            source_label = "blocked_bec_fraud"
        elif is_midcall_fix or is_payment_fix:
            source_label = "midcall_correction"
        elif is_remove_last:
            source_label = "remove_pending_item"
        elif is_w9_cmd:
            source_label = "w9_command"
        elif is_undo:
            source_label = "voice_undo"
        elif is_goodbye:
            source_label = "goodbye"
        elif is_help:
            source_label = "help_greeting"
        elif is_query:
            source_label = "voice_query"
        elif is_repeat:
            source_label = "repeat_readback"
        else:
            source_label = "deterministic_intent"
        meta: dict[str, Any] = {
            "source": source_label,
            "latency_ms": latency_ms,
            "active_lang": session.active_lang,
            "pii_redacted": list(pii_labels),
            "sms_receipt": sms_dict,
        }
        if bec_verdict_dict is not None:
            meta["verdict"] = bec_verdict_dict
        if bec_entry_dict is not None:
            meta["entry"] = bec_entry_dict
        elif (is_midcall_fix or is_payment_fix) and session.pending_verdict is not None and session.pending_entry is not None:
            meta["verdict"] = session.pending_verdict.to_dict()
            meta["entry"] = _mask_entry_dict(session.pending_entry.to_dict())
        ev_type = (
            "fraud_blocked"
            if (is_injection or is_bec)
            else ("audit_staged" if (is_midcall_fix or is_payment_fix) else "voice_turn")
        )
        await runtime.hub.publish(
            ev_type,
            {
                "call_sid": session.call_sid,
                "lang": session.active_lang,
                "transcript": transcript,
                "reply": "".join(str(f.get("token", "")) for f in frames if f.get("type") == "text"),
                "source": meta["source"],
                "latency_ms": latency_ms,
                "blocked": is_injection or is_bec,
                "pii_redacted": list(pii_labels),
                "verdict": meta.get("verdict"),
                "entry": meta.get("entry"),
                "snapshot": _public_snapshot(session),
            },
        )
        return frames, meta

    # Bookkeeping extraction path (Groq/Gemini Flash with automatic deterministic fallback)
    session.active_generation_id += 1
    session.turn_counter += 1
    turn_id = str(message.get("turnId", "")).strip() or f"turn-{session.turn_counter:04d}"
    session.transcript_log.append(
        {"event": "prompt", "turn_id": turn_id, "lang": session.active_lang, "text": transcript}
    )

    # Merge remembered partial vendor slot from prior turn when caller spoke merchant then paused (U09)
    extract_input = transcript
    if session.pending_partial and any(ch.isdigit() for ch in transcript):
        p_merch = session.pending_partial["merchant"]
        p_verb = "Sold to" if session.pending_partial.get("entry_type") == "SALE" else "Paid"
        p_pm = session.pending_partial.get("payment_method", "unspecified")
        pm_suffix = f" by {p_pm}" if p_pm and p_pm != "unspecified" else ""
        extract_input = f"{p_verb} {p_merch} {transcript}{pm_suffix}"

    history_before = tuple(session.conversation_history)
    session.record_user_turn(transcript)
    extract_coro = runtime.extractor.extract(
        extract_input,
        call_sid=session.call_sid or "CA_SIMULATED_001",
        turn_id=turn_id,
        active_lang=session.active_lang,
        default_merchant=session.default_merchant,
        has_w9_on_file=session.has_w9_on_file,
        conversation_history=history_before,
    )
    # Only emit a single subtle filler if remote LLM genuinely stalls past 1.35s
    # (prevents robotic "Checking." spam on normal sub-second turns).
    if on_stream_ack is not None and runtime.extractor.config.is_remote_enabled:
        extract_task = asyncio.create_task(extract_coro)
        done, _ = await asyncio.wait({extract_task}, timeout=1.35)
        if not done:
            ack_token = {
                "en-US": "One moment. ",
                "es-US": "Un momento. ",
                "vi-VN": "Chờ chút nhé. ",
            }.get(session.active_lang, "One moment. ")
            await on_stream_ack({"type": "text", "token": ack_token, "last": False, "preemptible": True})
        extraction = await extract_task
    else:
        extraction = await extract_coro

    parsed_batch = extraction.all_parsed
    if not parsed_batch:
        partial = extract_partial_merchant_slot(transcript)
        if partial is not None:
            session.pending_partial = partial
            clarify = {
                "en-US": f"Got it, {partial['merchant']}. How much was it, and how did you pay?",
                "es-US": f"Entendido, {partial['merchant']}. Cuánto fue y cómo pagó?",
                "vi-VN": f"Rồi, {partial['merchant']}. Số tiền bao nhiêu và trả bằng cách nào ạ?",
            }[session.active_lang]
            source_out = "partial_slot_prompt"
        else:
            clarify = {
                "en-US": "Please state the vendor or item and exact dollar amount, for example: paid Mike Plumbing 450 dollars.",
                "es-US": "Indique el proveedor y el monto exacto, por ejemplo: pagué 380 dólares a Roberto Roofing.",
                "vi-VN": "Mời bạn nói rõ tên đối tác hoặc món hàng kèm số tiền cụ thể để tôi kiểm toán giúp.",
            }[session.active_lang]
            source_out = extraction.source
        frames = stream_text_frames(clarify, max_chars=runtime.max_tts_chars)
        session.last_readback = clarify
        session.record_assistant_turn(clarify)
        latency_ms = round((time.monotonic() - started) * 1000.0, 2)
        await runtime.hub.publish(
            "voice_turn",
            {
                "call_sid": session.call_sid,
                "lang": session.active_lang,
                "transcript": transcript,
                "reply": clarify,
                "source": source_out,
                "fallback_reason": extraction.fallback_reason,
                "latency_ms": latency_ms,
                "snapshot": _public_snapshot(session),
            },
        )
        return frames, {
            "source": source_out,
            "fallback_reason": extraction.fallback_reason,
            "latency_ms": latency_ms,
        }

    enriched_batch: list[tuple[Any, Any]] = []
    for entry_item, ctx_item in parsed_batch:
        if session.caller_phone and not entry_item.caller_phone:
            entry_item = replace(entry_item, caller_phone=session.caller_phone)
        enriched_batch.append((entry_item, ctx_item))

    verdict, frames = session.audit_and_stage_batch(enriched_batch)
    last_entry = enriched_batch[-1][0]
    latency_ms = round((time.monotonic() - started) * 1000.0, 2)
    reply_txt = "".join(str(f.get("token", "")) for f in frames if f.get("type") == "text")

    await runtime.hub.publish(
        "fraud_blocked" if verdict.verdict == "REJECT_FRAUD" else "audit_staged",
        {
            "call_sid": session.call_sid,
            "turn_id": turn_id,
            "lang": session.active_lang,
            "transcript": transcript,
            "reply": reply_txt,
            "source": extraction.source,
            "fallback_reason": extraction.fallback_reason,
            "latency_ms": latency_ms,
            "staged_count": len(enriched_batch),
            "entry": _mask_entry_dict(last_entry.to_dict()),
            "verdict": verdict.to_dict(),
            "snapshot": _public_snapshot(session),
        },
    )
    return frames, {
        "source": extraction.source,
        "failover_used": extraction.failover_used,
        "fallback_reason": extraction.fallback_reason,
        "latency_ms": latency_ms,
        "staged_count": len(enriched_batch),
        "verdict": verdict.to_dict(),
        "entry": _mask_entry_dict(last_entry.to_dict()),
    }


def create_app(
    *,
    db_path: str | Path | None = None,
    env_override: Mapping[str, str] | None = None,
    extractor: LowLatencyVoiceExtractor | None = None,
    sms_dispatcher: TwilioSMSDispatcher | None = None,
    seed_demo: bool | None = None,
) -> FastAPI:
    """Create a configured, hermetic FastAPI application for LedgerVoice AI."""
    env = _build_runtime_env(env_override)
    resolved_db = Path(db_path) if db_path is not None else Path(env.get("LEDGERVOICE_DB_PATH", "data/ledgervoice.db"))
    if not resolved_db.is_absolute():
        resolved_db = REPO_ROOT / resolved_db

    store = CallLedgerStore(resolved_db)
    should_seed = (
        seed_demo
        if seed_demo is not None
        else env.get("LEDGERVOICE_SEED_SYNTHETIC_DEMO", "1").strip().lower() not in {"0", "false", "no"}
    )
    if should_seed:
        store.seed_synthetic_demo_data()

    try:
        max_chars = max(80, min(400, int(env.get("VOICE_MAX_RESPONSE_CHARS", str(DEFAULT_MAX_TTS_CHARS)))))
    except ValueError:
        max_chars = DEFAULT_MAX_TTS_CHARS

    llm_cfg = LLMConfig.from_env(env)
    sms_cfg = TwilioSMSConfig.from_env(env)
    vi_prov, vi_voice = validate_vi_tts_voice(
        env.get("VI_TTS_PROVIDER", DEFAULT_VI_TTS_PROVIDER),
        env.get("VI_TTS_VOICE", DEFAULT_VI_TTS_VOICE),
    )
    runtime = ServerRuntime(
        store=store,
        extractor=extractor or LowLatencyVoiceExtractor(llm_cfg),
        sms=sms_dispatcher or TwilioSMSDispatcher(sms_cfg),
        hub=LiveEventHub(history_size=80),
        twilio_auth_token=env.get("TWILIO_AUTH_TOKEN", "").strip(),
        twilio_phone_number=env.get("TWILIO_PHONE_NUMBER", "").strip(),
        public_base_url=env.get("PUBLIC_BASE_URL", "").strip(),
        vi_tts_provider=vi_prov,
        vi_tts_voice=vi_voice,
        us_timezone=env.get("US_TIMEZONE", "America/New_York").strip() or "America/New_York",
        state_code=env.get("US_STATE_CODE", "").strip().upper(),
        ws_ping_interval_s=25,
        max_tts_chars=max_chars,
        turn_timeout_s=llm_cfg.timeout_s,
        prompt_coalesce_s=(
            min(2.0, max(0.0, int(env["LEDGERVOICE_PROMPT_COALESCE_MS"]) / 1000.0))
            if env.get("LEDGERVOICE_PROMPT_COALESCE_MS", "").strip().isdigit()
            else (0.55 if llm_cfg.is_remote_enabled else 0.0)
        ),
        max_sessions=(
            min(2048, max(2, int(env["LEDGERVOICE_MAX_SESSIONS"])))
            if env.get("LEDGERVOICE_MAX_SESSIONS", "").strip().isdigit()
            else DEFAULT_MAX_SESSIONS
        ),
    )

    app = FastAPI(
        title="LedgerVoice AI — Zero-Trust Voice Bookkeeping & IRS 1099-NEC Guard",
        version="0.2.0",
        docs_url=None,
        redoc_url=None,
    )
    app.state.runtime = runtime

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = CSP_HEADER
        return response

    if WEB_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index_page() -> Response:
        index_file = WEB_DIR / "index.html"
        if not index_file.is_file():
            return JSONResponse({"service": "LedgerVoice AI", "status": "web_assets_missing"}, status_code=200)
        return FileResponse(str(index_file), media_type="text/html; charset=utf-8")

    @app.get("/health")
    async def health_check() -> dict[str, Any]:
        chain_valid, rows = runtime.store.verify_hash_chain()
        return {
            "status": "ok" if chain_valid else "degraded_chain",
            "service": "ledgervoice-ai",
            "chain_valid": chain_valid,
            "verified_rows": rows,
            "twilio_webhook_locked": bool(runtime.twilio_auth_token),
            "twilio_sms_ready": runtime.sms.config.is_ready,
            "llm_provider": runtime.extractor.config.provider,
            "llm_fallback_provider": (
                runtime.extractor.config.fallback.provider
                if runtime.extractor.config.fallback and runtime.extractor.config.fallback.is_remote_enabled
                else "none"
            ),
            "llm_thinking_budget": runtime.extractor.config.thinking_budget,
            "vi_tts_provider": runtime.vi_tts_provider,
            "vi_tts_voice": runtime.vi_tts_voice,
            "active_calls": len(runtime.live_sockets),
        }

    @app.get("/api/overview")
    async def api_overview(caller: str = "") -> dict[str, Any]:
        return runtime.overview_payload(caller_filter=caller)

    @app.get("/api/export/csv")
    async def api_export_csv(caller: str = "") -> Response:
        csv_body = runtime.store.export_quickbooks_csv(
            caller_filter=caller,
            tz_name=runtime.us_timezone,
        )
        return Response(
            content=csv_body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="ledgervoice_cpa_export.csv"'},
        )

    @app.post("/api/entries/{entry_id}/reverse")
    async def api_reverse_entry(entry_id: int) -> dict[str, Any]:
        try:
            rec_id, full_hash, detail = runtime.store.record_credit_memo_reversal(
                entry_id,
                reason="Owner 1-tap Credit Memo reversal",
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await runtime.hub.publish(
            "credit_memo_recorded",
            {"record_id": rec_id, "short_hash": full_hash[:8], **detail},
        )
        return {
            "ok": True,
            "record_id": rec_id,
            "entry_hash": full_hash,
            **detail,
            "overview": runtime.overview_payload(),
        }

    @app.post("/api/vendors/w9")
    async def api_set_vendor_w9(req: VendorW9Request) -> dict[str, Any]:
        updated = runtime.store.set_vendor_w9_status(req.merchant, req.has_w9)
        await runtime.hub.publish("vendor_w9_updated", updated)
        return {
            "ok": True,
            "vendor": updated,
            "overview": runtime.overview_payload(),
        }

    @app.post("/api/sessions/{call_sid}/pending/{item_index}/remove")
    async def api_remove_pending_item(call_sid: str, item_index: int) -> dict[str, Any]:
        session = runtime.sessions.get(call_sid)
        if session is None:
            raise HTTPException(status_code=404, detail="Active session not found")
        rem_res, frames = session.remove_pending_item(item_index)
        await _send_frames_to_live_call(runtime, call_sid, frames)
        await runtime.hub.publish(
            "pending_item_removed",
            {"call_sid": call_sid, "via": "web_1tap", **rem_res, "snapshot": _public_snapshot(session)},
        )
        return {
            "ok": True,
            **rem_res,
            "reply": "".join(str(f.get("token", "")) for f in frames if f.get("type") == "text"),
            "overview": runtime.overview_payload(),
        }

    @app.get("/api/twiml-preview")
    async def api_twiml_preview(request: Request) -> Response:
        base_url = _resolve_public_base_url(request, runtime.public_base_url)
        ws_url = _http_to_ws_url(base_url, "/ws/twilio")
        xml = build_conversation_relay_twiml(
            ws_url,
            custom_parameters={"merchant_name": "Harbor Bean Coffee Roasters"},
            application_reconnect=True,
            vi_tts_provider=runtime.vi_tts_provider,
            vi_tts_voice=runtime.vi_tts_voice,
            action_url=f"{base_url}/twiml/fallback?stage=retry",
        )
        return Response(content=xml, media_type="application/xml")

    async def _verify_twilio_webhook_request(request: Request) -> dict[str, str]:
        body = await request.body()
        if not validate_webhook_payload_size(body):
            raise HTTPException(status_code=413, detail="Webhook body exceeds 64 KB safety limit")

        sig_header = request.headers.get("x-twilio-signature", "")
        params = dict(parse_qsl(body.decode("utf-8", errors="replace"), keep_blank_values=True))
        verified = any(
            verify_twilio_signature(
                auth_token=runtime.twilio_auth_token,
                url=candidate_url,
                params=params,
                provided_signature=sig_header,
            )
            for candidate_url in _candidate_webhook_urls(request, runtime.public_base_url)
        )
        if not verified:
            raise HTTPException(status_code=403, detail="Invalid or missing X-Twilio-Signature")
        return params

    def _signed_twilio_ws_url(base_url: str) -> str:
        ws_url = _http_to_ws_url(base_url, "/ws/twilio")
        if runtime.twilio_auth_token.strip():
            wst = sign_ws_relay_token(runtime.twilio_auth_token)
            return f"{ws_url}?wst={wst}"
        return ws_url

    @app.post("/twiml/fallback")
    async def twilio_voice_fallback(request: Request, stage: str = "") -> Response:
        params = await _verify_twilio_webhook_request(request)
        session_status = params.get("SessionStatus", "").strip().lower()
        call_status = params.get("CallStatus", "").strip().lower()
        error_code = (params.get("ErrorCode", "") or params.get("ErrorMessage", "")).strip()
        handoff_data = params.get("HandoffData", "").strip().lower()

        # Normal hangup or clean {"type": "end"} goodbye MUST hang up cleanly instead of reconnecting
        if not error_code and (
            session_status in {"completed", "ended"}
            or call_status == "completed"
            or handoff_data.startswith("goodbye")
        ):
            hangup_xml = '<?xml version="1.0" encoding="UTF-8"?>\n<Response>\n  <Hangup/>\n</Response>\n'
            return Response(content=hangup_xml, media_type="application/xml")

        # On first ConversationRelay provider failure (stage=retry), fail over once to backup STT/TTS (U02)
        if stage.strip().lower() == "retry":
            base_url = _resolve_public_base_url(request, runtime.public_base_url)
            ws_url = _signed_twilio_ws_url(base_url)
            retry_xml = build_fallback_relay_twiml(
                ws_url,
                terminal_action_url=f"{base_url}/twiml/fallback",
                vi_tts_provider=runtime.vi_tts_provider,
                vi_tts_voice=runtime.vi_tts_voice,
            )
            return Response(content=retry_xml, media_type="application/xml")
        fallback_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<Response>\n"
            "  <Say voice=\"Polly.Joanna\">LedgerVoice AI is temporarily reconnecting. "
            "Your confirmed SHA-256 ledger entries remain safe. Please call back in a moment.</Say>\n"
            "</Response>\n"
        )
        return Response(content=fallback_xml, media_type="application/xml")

    @app.post("/twiml")
    async def twilio_voice_webhook(request: Request) -> Response:
        params = await _verify_twilio_webhook_request(request)

        base_url = _resolve_public_base_url(request, runtime.public_base_url)
        ws_url = _signed_twilio_ws_url(base_url)
        custom_params: dict[str, str] = {"merchant_name": "Harbor Bean Coffee Roasters"}
        if params.get("From"):
            custom_params["caller_phone"] = params["From"]
        twiml_xml = build_conversation_relay_twiml(
            ws_url,
            custom_parameters=custom_params,
            application_reconnect=True,
            vi_tts_provider=runtime.vi_tts_provider,
            vi_tts_voice=runtime.vi_tts_voice,
            action_url=f"{base_url}/twiml/fallback?stage=retry",
        )
        return Response(content=twiml_xml, media_type="application/xml")

    @app.post("/api/simulator/turn")
    async def api_simulator_turn(req: SimulatorTurnRequest) -> dict[str, Any]:
        if req.action == "reset":
            runtime.sessions.pop(req.call_sid, None)
            runtime.session_last_seen.pop(req.call_sid, None)
            await runtime.hub.publish("session_reset", {"call_sid": req.call_sid})
            return {
                "ok": True,
                "call_sid": req.call_sid,
                "frames": [],
                "reply": "Session reset.",
                "overview": runtime.overview_payload(),
            }

        session = runtime.get_or_create_session(
            req.call_sid,
            caller_phone=req.caller_phone,
            active_lang=req.lang,
        )
        if req.lang in SUPPORTED_VOICE_LANGUAGES and req.action == "prompt" and req.lang != session.active_lang:
            session.active_lang = req.lang

        frames: list[dict[str, Any]] = []
        meta: dict[str, Any] = {}

        if req.action == "prompt":
            frames, meta = await _process_prompt_async(
                runtime,
                session,
                {"type": "prompt", "voicePrompt": req.text, "lang": req.lang},
            )
        elif req.action == "dtmf":
            session.last_commit_result = None
            frames = session.handle_message({"type": "dtmf", "digit": req.digit})
            sms_dict: dict[str, Any] | None = None
            if session.last_commit_result is not None:
                sms_dict = await _finalize_commit_side_effects(
                    runtime,
                    session,
                    session.last_commit_result,
                    via=f"dtmf_{req.digit}",
                )
            reply_txt = "".join(str(f.get("token", "")) for f in frames if f.get("type") == "text")
            await runtime.hub.publish(
                "dtmf_event",
                {
                    "call_sid": session.call_sid,
                    "digit": req.digit,
                    "active_lang": session.active_lang,
                    "reply": reply_txt,
                    "sms_receipt": sms_dict,
                    "snapshot": _public_snapshot(session),
                },
            )
            meta = {"digit": req.digit, "active_lang": session.active_lang, "sms_receipt": sms_dict}
        elif req.action == "interrupt":
            frames = session.handle_message(
                {
                    "type": "interrupt",
                    "utteranceUntilInterrupt": req.text or "Read-back interrupted by speaker",
                    "durationUntilInterruptMs": 420,
                }
            )
            await runtime.hub.publish(
                "barge_in_interrupt",
                {
                    "call_sid": session.call_sid,
                    "utterance_until_interrupt": req.text or "Read-back interrupted by speaker",
                    "snapshot": _public_snapshot(session),
                },
            )
            meta = {"interrupted": True, "generation_cancelled": session.active_generation_id}

        reply_text = "".join(str(f.get("token", "")) for f in frames if f.get("type") == "text")
        return {
            "ok": True,
            "call_sid": session.call_sid,
            "active_lang": session.active_lang,
            "frames": frames,
            "reply": reply_text,
            "meta": meta,
            "session": _public_snapshot(session),
            "overview": runtime.overview_payload(),
        }

    @app.post("/api/sessions/{call_sid}/confirm")
    async def api_confirm_session(call_sid: str) -> dict[str, Any]:
        session = runtime.sessions.get(call_sid)
        if session is None:
            raise HTTPException(status_code=404, detail="Active session not found")
        commit_result, frames = session.commit_pending_with_receipt()
        await _send_frames_to_live_call(runtime, call_sid, frames)
        sms_dict = await _finalize_commit_side_effects(runtime, session, commit_result, via="web_1tap")
        return {
            "ok": commit_result.get("status") in {"CONFIRMED", "DUPLICATE_IGNORED"},
            "status": commit_result.get("status"),
            "record_id": commit_result.get("record_id"),
            "short_hash": commit_result.get("short_hash", ""),
            "reply": "".join(str(f.get("token", "")) for f in frames if f.get("type") == "text"),
            "sms_receipt": sms_dict,
            "overview": runtime.overview_payload(),
        }

    @app.post("/api/sessions/{call_sid}/cancel")
    async def api_cancel_session(call_sid: str) -> dict[str, Any]:
        session = runtime.sessions.get(call_sid)
        if session is None:
            raise HTTPException(status_code=404, detail="Active session not found")
        cancel_result, frames = session.cancel_pending_with_status()
        await _send_frames_to_live_call(runtime, call_sid, frames)
        await runtime.hub.publish(
            "entry_cancelled",
            {"call_sid": call_sid, "via": "web_1tap", "snapshot": _public_snapshot(session)},
        )
        return {
            "ok": True,
            **cancel_result,
            "reply": "".join(str(f.get("token", "")) for f in frames if f.get("type") == "text"),
            "overview": runtime.overview_payload(),
        }

    @app.websocket("/ws/dashboard")
    async def dashboard_websocket(websocket: WebSocket) -> None:
        await websocket.accept()
        queue = runtime.hub.subscribe()
        ping_timeout = max(5.0, float(runtime.ws_ping_interval_s))
        try:
            await websocket.send_json({"type": "initial_state", "overview": runtime.overview_payload()})
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=ping_timeout)
                except asyncio.TimeoutError:
                    # Keep Render's 60s reverse-proxy idle timeout from dropping the dashboard socket
                    await websocket.send_json({"type": "ping"})
                    continue
                await websocket.send_json(
                    {
                        "type": "live_event",
                        "event": event,
                        "overview": runtime.overview_payload(),
                    }
                )
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            runtime.hub.unsubscribe(queue)

    @app.websocket("/ws/twilio")
    async def twilio_conversation_relay_ws(websocket: WebSocket) -> None:
        if runtime.twilio_auth_token.strip():
            wst = websocket.query_params.get("wst", "")
            if not verify_ws_relay_token(runtime.twilio_auth_token, wst):
                await websocket.close(code=1008)
                return
        await websocket.accept()
        session: ConversationRelaySession | None = None
        active_prompt_task: asyncio.Task[None] | None = None
        partial_prompt_chunks: list[str] = []
        coalesce_turn_chunks: list[str] = []

        async def _cancel_inflight() -> None:
            nonlocal active_prompt_task
            if active_prompt_task is not None and not active_prompt_task.done():
                active_prompt_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await active_prompt_task
            active_prompt_task = None

        async def _run_prompt_and_stream(
            sess: ConversationRelaySession,
            msg: Mapping[str, Any],
            *,
            coalesce_delay_s: float = 0.0,
        ) -> None:
            sent_open_ack = False
            sent_final_text = False
            try:
                if coalesce_delay_s > 0.0:
                    await asyncio.sleep(coalesce_delay_s)
                merged_chunks = list(coalesce_turn_chunks)
                coalesce_turn_chunks.clear()
                effective_msg: dict[str, Any] = dict(msg)
                if merged_chunks:
                    effective_msg["voicePrompt"] = " ".join(merged_chunks).strip()

                async def _emit_ack(ack_frame: dict[str, Any]) -> None:
                    nonlocal sent_open_ack
                    sent_open_ack = True
                    await websocket.send_json(ack_frame)

                frames, _ = await _process_prompt_async(
                    runtime,
                    sess,
                    effective_msg,
                    on_stream_ack=_emit_ack,
                )
                for frame in frames:
                    if frame.get("type") == "text" and frame.get("last") is True:
                        sent_final_text = True
                    await websocket.send_json(frame)
                if sent_open_ack and not sent_final_text:
                    await websocket.send_json({"type": "text", "token": "", "last": True})
            except asyncio.CancelledError:
                return
            except (WebSocketDisconnect, RuntimeError):
                return
            except Exception:
                # Never leave ConversationRelay hanging with an unclosed last:false text stream
                with contextlib.suppress(WebSocketDisconnect, RuntimeError):
                    await websocket.send_json(
                        {
                            "type": "text",
                            "token": "Sorry, I hit a brief snag. Please repeat your last item.",
                            "last": True,
                        }
                    )

        try:
            while True:
                raw_text = await websocket.receive_text()
                if len(raw_text) > 32_768:
                    continue
                try:
                    message = json.loads(raw_text)
                except ValueError:
                    continue
                if not isinstance(message, Mapping):
                    continue

                msg_type = str(message.get("type", "")).strip().lower()
                if msg_type == "setup":
                    is_reconnect = str(message.get("reconnect", "")).strip().lower() in {"1", "true", "yes"}
                    call_sid = str(message.get("callSid", "")).strip() or "CA_TWILIO_LIVE_001"
                    raw_params = message.get("customParameters")
                    params = raw_params if isinstance(raw_params, Mapping) else {}
                    caller = str(message.get("from", "") or params.get("caller_phone", "")).strip()
                    session = runtime.get_or_create_session(call_sid, caller_phone=caller)
                    runtime.live_sockets[call_sid] = websocket
                    setup_frames = session.handle_message(message)
                    for frame in setup_frames:
                        await websocket.send_json(frame)
                    await runtime.hub.publish(
                        "call_reconnected" if is_reconnect else "call_connected",
                        {
                            "call_sid": session.call_sid,
                            "active_lang": session.active_lang,
                            "caller_masked": _mask_phone(session.caller_phone),
                            "reconnect_count": session.reconnect_count,
                            "snapshot": _public_snapshot(session),
                        },
                    )
                    continue

                if session is None:
                    session = runtime.get_or_create_session("CA_TWILIO_LIVE_001")
                    runtime.live_sockets[session.call_sid] = websocket

                if msg_type == "interrupt":
                    if is_short_noise_interrupt(message):
                        session.handle_message(message)
                        await runtime.hub.publish(
                            "barge_in_noise_ignored",
                            {
                                "call_sid": session.call_sid,
                                "utterance_until_interrupt": str(message.get("utteranceUntilInterrupt", "")),
                                "duration_ms": message.get("durationUntilInterruptMs"),
                                "snapshot": _public_snapshot(session),
                            },
                        )
                        continue
                    await _cancel_inflight()
                    partial_prompt_chunks.clear()
                    coalesce_turn_chunks.clear()
                    session.handle_message(message)
                    await runtime.hub.publish(
                        "barge_in_interrupt",
                        {
                            "call_sid": session.call_sid,
                            "utterance_until_interrupt": str(message.get("utteranceUntilInterrupt", "")),
                            "snapshot": _public_snapshot(session),
                        },
                    )
                    continue

                if msg_type == "dtmf":
                    await _cancel_inflight()
                    partial_prompt_chunks.clear()
                    coalesce_turn_chunks.clear()
                    session.last_commit_result = None
                    dtmf_frames = session.handle_message(message)
                    for frame in dtmf_frames:
                        await websocket.send_json(frame)
                    sms_dict: dict[str, Any] | None = None
                    if session.last_commit_result is not None:
                        sms_dict = await _finalize_commit_side_effects(
                            runtime,
                            session,
                            session.last_commit_result,
                            via=f"twilio_dtmf_{message.get('digit', '')}",
                        )
                    await runtime.hub.publish(
                        "dtmf_event",
                        {
                            "call_sid": session.call_sid,
                            "digit": str(message.get("digit", "")),
                            "active_lang": session.active_lang,
                            "sms_receipt": sms_dict,
                            "snapshot": _public_snapshot(session),
                        },
                    )
                    continue

                if msg_type == "error":
                    err_frames = session.handle_message(message)
                    for frame in err_frames:
                        await websocket.send_json(frame)
                    await runtime.hub.publish(
                        "twilio_relay_error",
                        {
                            "call_sid": session.call_sid,
                            "code": str(message.get("code", "") or message.get("errorCode", "")),
                            "description": str(message.get("description", "") or message.get("message", ""))[:160],
                            "snapshot": _public_snapshot(session),
                        },
                    )
                    continue

                if msg_type == "prompt":
                    raw_chunk = str(message.get("voicePrompt", "")).strip()
                    if message.get("last") is False:
                        if raw_chunk:
                            partial_prompt_chunks.append(raw_chunk)
                        continue
                    combined_parts = [*partial_prompt_chunks, raw_chunk] if raw_chunk else list(partial_prompt_chunks)
                    partial_prompt_chunks.clear()
                    full_chunk = " ".join(p for p in combined_parts if p).strip()
                    if not full_chunk:
                        continue
                    if is_ambient_noise_prompt(full_chunk) and not coalesce_turn_chunks:
                        session.record_ignored_noise_prompt(full_chunk)
                        await runtime.hub.publish(
                            "ambient_noise_ignored",
                            {
                                "call_sid": session.call_sid,
                                "transcript": full_chunk[:60],
                                "snapshot": _public_snapshot(session),
                            },
                        )
                        continue
                    coalesce_turn_chunks.append(full_chunk)
                    await _cancel_inflight()
                    active_prompt_task = asyncio.create_task(
                        _run_prompt_and_stream(
                            session,
                            message,
                            coalesce_delay_s=runtime.prompt_coalesce_s,
                        )
                    )
                    continue

        except WebSocketDisconnect:
            pass
        finally:
            await _cancel_inflight()
            if session is not None:
                runtime.live_sockets.pop(session.call_sid, None)
                await runtime.hub.publish(
                    "call_disconnected",
                    {"call_sid": session.call_sid, "snapshot": _public_snapshot(session)},
                )

    return app


app = create_app()
