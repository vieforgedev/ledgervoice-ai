"""Twilio ConversationRelay Protocol State Machine & Hardened TwiML Builder.

Pure Python stdlib (zero external dependencies) implementing:
  - Noise-hardened TwiML (<ConversationRelay> with interruptSensitivity="low",
    ignoreBackchannel="true", dtmfDetection="true", non-PCI domain hints, and
    pre-declared <Language> blocks for en-US, es-US, and dedicated vi-VN).
  - Full WebSocket JSON event lifecycle: setup, prompt, text streaming tokens,
    interrupt (barge-in cancellation), dtmf (1=confirm, 2=cancel, 3=vi-VN, 4=es-US),
    and dynamic {"type": "language"} switching (never routing Vietnamese into multi).
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from html import escape as xml_escape
from typing import Any

from product.core.call_session import CallLedgerStore
from product.core.models import MAX_MINOR_AMOUNT, VoiceLedgerEntry, VoiceLineItem, format_money_for_speech
from product.core.us_audit_rules import (
    SUPPORTED_VOICE_LANGUAGES,
    USAuditVerdict,
    USContext,
    audit_voice_entry,
    build_atc_readback,
    detect_bec_bank_change,
    parse_spoken_entry_deterministic,
)
from product.core.us_market_utils import (
    format_code_for_tts,
    normalize_spoken_money_idioms,
    redact_sensitive_pii,
    us_local_tax_year,
)
from product.core.voice_policy import (
    DEFAULT_MAX_TTS_CHARS,
    DEFAULT_VOICE_TIMEOUT_S,
    TurnBudget,
    detect_voice_prompt_injection,
    fold_vietnamese_ascii,
    sanitize_for_tts,
)

DEFAULT_DOMAIN_HINTS = (
    "1099-NEC,1099-K,Schedule C,W-9,Zelle,Venmo,Cash App,PayPal,Home Depot,Lowe's,Pilot,Love's,"
    "DEF,IFTA,retainage,tip,mileage,credit card,check,cash,acrylic,gel,plumbing,nail salon,"
    "invoice,subtotal,confirm,cancel,repeat"
)
DEFAULT_WELCOME_GREETING = (
    "Hi, this is LedgerVoice AI, your automated bookkeeping assistant. "
    "This call is logged for audit verification. Speak your bill or sale, or press 3 for Vietnamese."
)
DEFAULT_VI_TTS_PROVIDER = "google"
DEFAULT_VI_TTS_VOICE = "vi-VN-Wavenet-A"
ALLOWED_VI_TTS_PROVIDERS = frozenset({"google", "elevenlabs"})
_FORBIDDEN_VI_VOICE_TOKENS = ("multilingual_v2", "multilingual-v2", "multilingual v2")
MAX_CONVERSATION_HISTORY = 12
DTMF_DEBOUNCE_S = 0.25

_CONFIRM_WORDS = frozenset({"confirm", "yes", "yep", "correct", "save", "confirmar", "sí", "si", "xác nhận", "đồng ý", "lưu"})
_CANCEL_WORDS = frozenset({"cancel", "no", "nope", "discard", "cancelar", "hủy", "bỏ qua"})
_REPEAT_PHRASES = (
    "repeat", "say that again", "didn't catch", "did not catch", "read back", "read again",
    "đọc lại", "doc lai", "nhắc lại", "nhac lai", "nói lại", "noi lai",
    "repetir", "repita", "otra vez",
)
_MIDCALL_CORRECTION_RE = re.compile(
    r"\b(?:change\s+(?:that|it|the\s+amount)?\s*to|make\s+(?:that|it)\s+|actually\s+(?:it'?s\s+|make\s+it\s+)?|wait[,\s]+(?:no[,\s]+)?(?:change|make|it'?s)?\s*(?:to\s+)?|no[,\s]+(?:it'?s|make\s+it)\s+"
    r"|doi\s+(?:lai\s+)?thanh|sua\s+(?:lai\s+)?thanh|nham[,\s]+(?:doi|sua)?\s*thanh|cambiar\s+a)\s*\$?(\d[\d,]*(?:\.\d{1,2})?)\b",
    re.IGNORECASE,
)
_VOICE_QUERY_VENDOR_RE = re.compile(
    r"(?:how\s+much\s+(?:have\s+i|did\s+i|we)\s+(?:paid|pay|spend|spent)\s+(?:to\s+|for\s+|on\s+)?([a-z0-9 '&.-]{2,40}?)(?:\s+(?:this\s+year|so\s+far|ytd|total))?\??$"
    r"|(?:ytd|total|1099)\s+(?:for|to|status\s+for)\s+([a-z0-9 '&.-]{2,40}?)\??$"
    r"|(?:nam\s+nay|tong\s+cong|da)\s+(?:tra|chi)\s+(?:cho\s+)?([a-z0-9 '&.-]{2,40}?)\s+(?:bao\s+nhieu|may\s+do)"
    r"|cuanto\s+(?:pague|he\s+pagado)\s+a\s+([a-z0-9 '&.-]{2,40}?)\??$)",
    re.IGNORECASE,
)
_VOICE_QUERY_SUMMARY_RE = re.compile(
    r"(?:what'?s\s+my\s+(?:total|summary|balance|spend|sales)|how\s+much\s+(?:did\s+i|have\s+i)\s+(?:spend|make|sell)\s+(?:today|this\s+year|so\s+far)"
    r"|tong\s+(?:chi|thu|ket|so\s+sach)|hom\s+nay\s+(?:thu|chi)\s+bao\s+nhieu|resumen\s+(?:de\s+)?(?:hoy|gastos|ventas))",
    re.IGNORECASE,
)


def is_repeat_intent(transcript: str) -> bool:
    """Return True if caller asks to repeat the last read-back (M24)."""
    folded = fold_vietnamese_ascii(transcript)
    return bool(folded) and any(p in folded for p in _REPEAT_PHRASES)


def extract_midcall_amount_correction(transcript: str) -> int | None:
    """Extract corrected USD integer cents if caller says 'change that to $350' (M16)."""
    norm = normalize_spoken_money_idioms(transcript)
    folded = fold_vietnamese_ascii(norm)
    m = _MIDCALL_CORRECTION_RE.search(folded)
    if m is None:
        return None
    raw = m.group(1).replace(",", "").strip()
    if "." in raw:
        whole, frac = raw.split(".", 1)
        amt = int(whole or "0") * 100 + int((frac + "00")[:2])
    else:
        amt = int(raw) * 100
    return amt if 0 < amt <= MAX_MINOR_AMOUNT else None


def detect_voice_query(transcript: str) -> tuple[str, str] | None:
    """Detect read-only voice ledger query ('vendor', name) or ('summary', '') (M20)."""
    folded = fold_vietnamese_ascii(transcript).strip(" ?.!")
    if not folded:
        return None
    m_v = _VOICE_QUERY_VENDOR_RE.search(folded)
    if m_v is not None:
        cand = next((g for g in m_v.groups() if g and g.strip()), "")
        cleaned = cand.strip(" ?.,")
        if cleaned and cleaned not in {"today", "this year", "so far"}:
            return ("vendor", cleaned)
    if _VOICE_QUERY_SUMMARY_RE.search(folded):
        return ("summary", "")
    return None


def validate_vi_tts_voice(tts_provider: str, voice: str) -> tuple[str, str]:
    """Validate dedicated vi-VN TTS voice (forbids ElevenLabs Multilingual v2)."""
    prov = tts_provider.strip().lower() or DEFAULT_VI_TTS_PROVIDER
    v = voice.strip() or DEFAULT_VI_TTS_VOICE
    if prov not in ALLOWED_VI_TTS_PROVIDERS:
        raise ValueError(f"Unsupported vi-VN ttsProvider '{tts_provider}'; use google or elevenlabs")
    v_low = v.lower()
    if any(tok in v_low for tok in _FORBIDDEN_VI_VOICE_TOKENS):
        raise ValueError(
            "ElevenLabs Multilingual v2 is forbidden for vi-VN; use Google Chirp3-HD/WaveNet or ElevenLabs Flash v2.5"
        )
    if prov == "elevenlabs" and not any(tok in v_low for tok in ("flash_v2_5", "flash_v2.5", "flash-v2.5", "flash v2.5")):
        raise ValueError("For ElevenLabs vi-VN, configure a Flash v2.5 voice/model (never Multilingual v2)")
    return prov, v


def build_conversation_relay_twiml(
    websocket_url: str,
    *,
    welcome_greeting: str = DEFAULT_WELCOME_GREETING,
    hints: str = DEFAULT_DOMAIN_HINTS,
    custom_parameters: Mapping[str, str] | None = None,
    application_reconnect: bool = True,
    vi_tts_provider: str = DEFAULT_VI_TTS_PROVIDER,
    vi_tts_voice: str = DEFAULT_VI_TTS_VOICE,
    action_url: str = "",
) -> str:
    """Build hardened TwiML XML for Twilio ConversationRelay (en-US, es-US, vi-VN)."""
    url = websocket_url.strip()
    if not (url.startswith("wss://") or url.startswith("ws://127.0.0.1") or url.startswith("ws://localhost")):
        raise ValueError("websocket_url must use wss:// (or localhost ws:// for local testing)")

    vi_prov, vi_voice = validate_vi_tts_voice(vi_tts_provider, vi_tts_voice)
    greeting_safe = xml_escape(sanitize_for_tts(welcome_greeting, max_chars=240), quote=True)
    hints_safe = xml_escape(hints.strip(), quote=True)
    url_safe = xml_escape(url, quote=True)
    vi_prov_safe = xml_escape(vi_prov, quote=True)
    vi_voice_safe = xml_escape(vi_voice, quote=True)
    reconnect_attr = "true" if application_reconnect else "false"
    connect_open = (
        f'<Connect action="{xml_escape(action_url.strip(), quote=True)}" method="POST">'
        if action_url.strip()
        else "<Connect>"
    )

    param_lines: list[str] = []
    if custom_parameters:
        for key in sorted(custom_parameters.keys()):
            k_clean = key.strip()
            if not k_clean:
                continue
            v_clean = str(custom_parameters[key]).strip()
            param_lines.append(
                f'      <Parameter name="{xml_escape(k_clean, quote=True)}" value="{xml_escape(v_clean, quote=True)}" />'
            )

    params_block = ("\n" + "\n".join(param_lines)) if param_lines else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<Response>\n"
        f"  {connect_open}\n"
        f'    <ConversationRelay url="{url_safe}" '
        f'welcomeGreeting="{greeting_safe}" '
        f'applicationReconnect="{reconnect_attr}" '
        'interruptSensitivity="low" '
        'ignoreBackchannel="true" '
        'dtmfDetection="true" '
        f'hints="{hints_safe}">\n'
        '      <Language code="en-US" transcriptionProvider="deepgram" speechModel="nova-3" ttsProvider="google" voice="en-US-Neural2-F" />\n'
        '      <Language code="es-US" transcriptionProvider="deepgram" speechModel="nova-3" ttsProvider="google" voice="es-US-Neural2-A" />\n'
        f'      <Language code="vi-VN" transcriptionProvider="deepgram" ttsProvider="{vi_prov_safe}" voice="{vi_voice_safe}" />'
        f"{params_block}\n"
        "    </ConversationRelay>\n"
        "  </Connect>\n"
        "</Response>\n"
    )


def stream_text_frames(
    text: str,
    *,
    max_chars: int = DEFAULT_MAX_TTS_CHARS,
    chunk_words: int = 6,
) -> list[dict[str, Any]]:
    """Split a TTS-safe response into properly spaced Twilio ConversationRelay text frames."""
    clean = sanitize_for_tts(text, max_chars=max_chars)
    if not clean:
        return []
    words = clean.split(" ")
    step = max(1, int(chunk_words))
    chunks = [" ".join(words[i : i + step]) for i in range(0, len(words), step)]
    frames: list[dict[str, Any]] = []
    for idx, chunk in enumerate(chunks):
        is_last = idx == len(chunks) - 1
        token = chunk if is_last else f"{chunk} "
        frames.append({"type": "text", "token": token, "last": is_last})
    return frames


def build_language_switch_frame(target_lang: str) -> dict[str, Any]:
    """Build Twilio ConversationRelay dynamic language switch JSON frame."""
    if target_lang not in SUPPORTED_VOICE_LANGUAGES:
        raise ValueError(f"Unsupported language target: {target_lang}")
    return {
        "type": "language",
        "ttsLanguage": target_lang,
        "transcriptionLanguage": target_lang,
    }


@dataclass
class ConversationRelaySession:
    """Stateful per-call ConversationRelay controller with barge-in & idempotent ledger."""

    store: CallLedgerStore
    call_sid: str = ""
    session_id: str = ""
    caller_phone: str = ""
    active_lang: str = "en-US"
    default_merchant: str = "Harbor Bean Coffee Roasters"
    has_w9_on_file: bool = False
    turn_counter: int = 0
    active_generation_id: int = 0
    pending_entry: VoiceLedgerEntry | None = None
    pending_verdict: USAuditVerdict | None = None
    last_readback: str = ""
    last_commit_result: dict[str, Any] | None = None
    reconnect_count: int = 0
    interrupted_utterances: list[str] = field(default_factory=list)
    transcript_log: list[dict[str, Any]] = field(default_factory=list)
    conversation_history: list[dict[str, str]] = field(default_factory=list)
    clock: Callable[[], float] = time.monotonic
    timeout_s: float = DEFAULT_VOICE_TIMEOUT_S
    us_timezone: str = "America/New_York"
    state_code: str = ""
    last_dtmf_digit: str = ""
    last_dtmf_at: float = -10.0
    last_pii_redacted: tuple[str, ...] = ()
    relay_errors: list[dict[str, Any]] = field(default_factory=list)

    def record_user_turn(self, text: str) -> None:
        clean = " ".join(text.strip().split())
        if not clean:
            return
        self.conversation_history.append({"role": "user", "content": clean[:300]})
        if len(self.conversation_history) > MAX_CONVERSATION_HISTORY:
            del self.conversation_history[:-MAX_CONVERSATION_HISTORY]

    def record_assistant_turn(self, text: str) -> None:
        clean = " ".join(text.strip().split())
        if not clean:
            return
        self.conversation_history.append({"role": "assistant", "content": clean[:300]})
        if len(self.conversation_history) > MAX_CONVERSATION_HISTORY:
            del self.conversation_history[:-MAX_CONVERSATION_HISTORY]

    def handle_message(self, message: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Process one incoming Twilio ConversationRelay JSON frame and emit outgoing frames."""
        msg_type = str(message.get("type", "")).strip().lower()
        if msg_type == "setup":
            return self._handle_setup(message)
        if msg_type == "interrupt":
            return self._handle_interrupt(message)
        if msg_type == "dtmf":
            return self._handle_dtmf(message)
        if msg_type == "prompt":
            return self._handle_prompt(message)
        if msg_type == "error":
            return self._handle_error(message)
        return []

    def _handle_error(self, message: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Handle Twilio ConversationRelay error frames (64101-64112) gracefully without crashing (M22)."""
        code = str(message.get("code", "") or message.get("errorCode", "")).strip()
        desc = str(message.get("description", "") or message.get("message", "")).strip()[:160]
        rec = {"event": "relay_error", "code": code, "description": desc}
        self.relay_errors.append(rec)
        self.transcript_log.append(rec)
        if code == "64112":
            fallback = {
                "en-US": "Audio hiccup recovered. Please repeat your last bill or press 0 to hear the summary.",
                "es-US": "Audio recuperado. Repita su factura o presione 0 para escuchar el resumen.",
                "vi-VN": "Âm thanh đã ổn định lại. Mời bạn đọc lại đơn hoặc bấm phím 0 để nghe lại.",
            }[self.active_lang]
            return stream_text_frames(fallback)
        return []

    def _repeat_last_readback(self) -> list[dict[str, Any]]:
        if self.last_readback:
            return stream_text_frames(self.last_readback)
        empty_msg = {
            "en-US": "Nothing to repeat yet. Speak a bill or sale whenever ready.",
            "es-US": "Nada que repetir todavía. Diga una factura o venta cuando esté listo.",
            "vi-VN": "Chưa có nội dung để đọc lại. Mời bạn đọc hóa đơn hoặc đơn bán hàng.",
        }[self.active_lang]
        return stream_text_frames(empty_msg)

    def _answer_voice_query(self, kind: str, target: str) -> list[dict[str, Any]]:
        res = self.store.query_vendor_or_summary(target if kind == "vendor" else "")
        if kind == "vendor":
            if res.get("matched") and isinstance(res.get("vendor"), dict):
                v = res["vendor"]
                ytd_str = format_money_for_speech(int(v["ytd_minor"]), "USD")
                pct = int(v["threshold_pct"])
                status_note_en = "W-9 required now." if v["status"] == "EXCEEDED_W9_REQUIRED" else f"{pct} percent of the 2,000 dollar 1099-NEC limit."
                status_note_vi = "Cần thu mẫu W-9 ngay." if v["status"] == "EXCEEDED_W9_REQUIRED" else f"đạt {pct} phần trăm ngưỡng 2,000 đô mẫu 1099-NEC."
                reply = {
                    "en-US": f"{v['merchant']} year to date is {ytd_str} across {v['payout_count']} payouts, {status_note_en}",
                    "es-US": f"Total anual para {v['merchant']} es {ytd_str} en {v['payout_count']} pagos, {pct} por ciento del límite 1099.",
                    "vi-VN": f"Tổng lũy kế năm nay cho {v['merchant']} là {ytd_str} qua {v['payout_count']} lần chi, {status_note_vi}",
                }[self.active_lang]
            else:
                reply = {
                    "en-US": f"No confirmed 1099 payouts found for {target} yet.",
                    "es-US": f"No hay pagos confirmados todavía para {target}.",
                    "vi-VN": f"Chưa có khoản chi đã chốt nào cho {target} trong năm nay.",
                }[self.active_lang]
        else:
            s = res.get("summary", {})
            sales_str = format_money_for_speech(int(s.get("usd_sales_minor", 0)), "USD")
            exp_str = format_money_for_speech(int(s.get("usd_expenses_minor", 0)), "USD")
            alerts = int(s.get("vendors_1099_alert_count", 0))
            reply = {
                "en-US": f"Verified ledger summary: {sales_str} in sales, {exp_str} in expenses, {alerts} vendors near or over 1099 limit.",
                "es-US": f"Resumen verificado: {sales_str} en ventas, {exp_str} en gastos, {alerts} contratistas cerca del límite 1099.",
                "vi-VN": f"Tổng kết sổ đã khóa: doanh thu {sales_str}, chi phí {exp_str}, có {alerts} nhà thầu sắp hoặc vượt ngưỡng 1099.",
            }[self.active_lang]
        self.last_readback = reply
        self.record_assistant_turn(reply)
        return stream_text_frames(reply)

    def _apply_midcall_amount_correction(self, new_minor: int) -> tuple[USAuditVerdict, list[dict[str, Any]]]:
        assert self.pending_entry is not None
        prev = self.pending_entry
        corrected = VoiceLedgerEntry(
            call_sid=prev.call_sid,
            turn_id=f"{prev.turn_id}-fix",
            merchant=prev.merchant,
            entry_type=prev.entry_type,
            currency=prev.currency,
            items=(
                VoiceLineItem(
                    description=prev.items[0].description,
                    quantity=1,
                    unit_price_minor=new_minor,
                    claimed_line_total_minor=new_minor,
                ),
            ),
            claimed_total_minor=new_minor,
            tax_rate_bps=prev.tax_rate_bps,
            notes=f"{prev.notes[:140]} [corrected]",
            payment_method=prev.payment_method,
            business_purpose=prev.business_purpose,
            tip_minor=min(prev.tip_minor, new_minor),
            retainage_minor=prev.retainage_minor,
            caller_phone=prev.caller_phone or self.caller_phone,
        )
        was_sub = bool(self.pending_verdict and self.pending_verdict.projected_1099_ytd_minor > 0)
        local_year, _ = us_local_tax_year(self.us_timezone)
        ctx = USContext(
            is_subcontractor_payout=was_sub or corrected.entry_type == "EXPENSE",
            has_w9_on_file=self.has_w9_on_file,
            raw_transcript=corrected.notes,
            tax_year=local_year,
            state_code=self.state_code,
        )
        return self.audit_and_stage_entry(corrected, ctx)

    def _handle_setup(self, message: Mapping[str, Any]) -> list[dict[str, Any]]:
        is_reconnect = str(message.get("reconnect", "")).strip().lower() in {"1", "true", "yes"}
        incoming_sid = str(message.get("callSid", "")).strip()
        if is_reconnect and self.call_sid and (not incoming_sid or incoming_sid == self.call_sid):
            self.reconnect_count += 1
            if self.active_lang != "en-US":
                return [build_language_switch_frame(self.active_lang)]
            return []

        self.call_sid = incoming_sid or "CA_SIMULATED_001"
        self.session_id = str(message.get("sessionId", "")).strip() or "VX_SIMULATED_001"
        caller = str(message.get("from", "") or message.get("caller", "")).strip()
        if caller:
            self.caller_phone = caller
        raw_params = message.get("customParameters")
        params = raw_params if isinstance(raw_params, Mapping) else {}
        if params.get("merchant_name"):
            self.default_merchant = str(params["merchant_name"]).strip()
        if str(params.get("has_w9_on_file", "")).strip().lower() in {"1", "true", "yes"}:
            self.has_w9_on_file = True
        pref_lang = str(params.get("preferred_lang", "")).strip()
        if pref_lang in SUPPORTED_VOICE_LANGUAGES and pref_lang != self.active_lang:
            self.active_lang = pref_lang
            return [build_language_switch_frame(pref_lang)]
        return []

    def _handle_interrupt(self, message: Mapping[str, Any]) -> list[dict[str, Any]]:
        self.active_generation_id += 1
        partial = str(message.get("utteranceUntilInterrupt", "")).strip()
        if partial:
            self.interrupted_utterances.append(partial)

        # Truncate the latest assistant turn in LLM history to what the caller actually heard
        for idx in range(len(self.conversation_history) - 1, -1, -1):
            if self.conversation_history[idx].get("role") == "assistant":
                if partial:
                    original = self.conversation_history[idx].get("content", "")
                    if len(partial) < len(original):
                        self.conversation_history[idx]["content"] = f"{partial} [interrupted]"
                    else:
                        self.conversation_history[idx]["content"] = partial
                else:
                    self.conversation_history.pop(idx)
                break

        raw_dur = message.get("durationUntilInterruptMs", 0)
        try:
            dur_ms = max(0, int(raw_dur or 0))
        except (TypeError, ValueError):
            dur_ms = 0
        self.transcript_log.append(
            {
                "event": "interrupt",
                "generation_cancelled": self.active_generation_id,
                "utterance_until_interrupt": partial,
                "duration_ms": dur_ms,
            }
        )
        return []

    def _switch_language(self, target_lang: str) -> list[dict[str, Any]]:
        self.active_lang = target_lang
        frames: list[dict[str, Any]] = [build_language_switch_frame(target_lang)]
        greeting = {
            "en-US": "Switched to English. Speak your bill or sale whenever ready.",
            "es-US": "Cambiado a español. Diga su factura o venta cuando esté listo.",
            "vi-VN": "Đã chuyển sang Tiếng Việt. Mời bạn đọc đơn bán hàng hoặc hóa đơn cần kiểm toán.",
        }[target_lang]
        frames.extend(stream_text_frames(greeting))
        return frames

    def commit_pending_with_receipt(self) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Commit pending entry idempotently and return (structured_result, tts_frames)."""
        if self.pending_entry is None or self.pending_verdict is None:
            no_pending = {
                "en-US": "There is no pending entry to confirm. Speak a sale or expense first.",
                "es-US": "No hay ningún registro pendiente. Diga una venta o gasto primero.",
                "vi-VN": "Chưa có đơn nào đang chờ chốt. Mời bạn đọc đơn bán hoặc chi phí trước.",
            }[self.active_lang]
            self.last_commit_result = {"status": "NO_PENDING"}
            return self.last_commit_result, stream_text_frames(no_pending)

        if self.pending_verdict.verdict == "REJECT_FRAUD":
            blocked = {
                "en-US": "Cannot confirm a blocked high-risk entry over voice. Review it on your web dashboard.",
                "es-US": "No se puede confirmar un registro bloqueado por riesgo alto. Revíselo en la web.",
                "vi-VN": "Không thể chốt đơn rủi ro cao qua giọng nói. Hãy kiểm tra trên bảng điều khiển web.",
            }[self.active_lang]
            self.pending_entry = None
            self.pending_verdict = None
            self.last_readback = ""
            self.last_commit_result = {"status": "BLOCKED_FRAUD"}
            return self.last_commit_result, stream_text_frames(blocked)

        entry = self.pending_entry
        verdict = self.pending_verdict
        rec_id, created = self.store.record_entry_idempotent(entry, confirmation_status="CONFIRMED")
        full_hash = self.store.get_entry_hash(rec_id)
        short_hash = full_hash[:8]
        self.pending_entry = None
        self.pending_verdict = None
        self.last_readback = ""

        self.last_commit_result = {
            "status": "CONFIRMED" if created else "DUPLICATE_IGNORED",
            "record_id": rec_id,
            "created": created,
            "entry_hash": full_hash,
            "short_hash": short_hash,
            "entry": entry,
            "verdict": verdict,
        }

        spoken_code = format_code_for_tts(short_hash)
        if not created:
            dup_msg = {
                "en-US": f"Already saved as entry {rec_id}, audit code {spoken_code}. No duplicate created.",
                "es-US": f"Ya guardado como registro {rec_id}, código {spoken_code}. Sin duplicado.",
                "vi-VN": f"Đơn này đã được lưu ở mã {rec_id}, mã kiểm toán {spoken_code}, không ghi trùng.",
            }[self.active_lang]
            return self.last_commit_result, stream_text_frames(dup_msg)

        saved_msg = {
            "en-US": f"Confirmed and locked as entry {rec_id}, audit code {spoken_code}. Anything else?",
            "es-US": f"Confirmado en el registro {rec_id}, código {spoken_code}. Algo más?",
            "vi-VN": f"Đã chốt và khóa sổ mã {rec_id}, mã kiểm toán {spoken_code}. Bạn cần ghi thêm đơn nào không?",
        }[self.active_lang]
        return self.last_commit_result, stream_text_frames(saved_msg)

    def _commit_pending(self) -> list[dict[str, Any]]:
        _, frames = self.commit_pending_with_receipt()
        return frames

    def cancel_pending_with_status(self) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Discard any pending entry and return (status_dict, tts_frames)."""
        had_pending = self.pending_entry is not None
        self.pending_entry = None
        self.pending_verdict = None
        self.last_readback = ""
        msg = {
            "en-US": "Cancelled. You can speak the corrected entry now.",
            "es-US": "Cancelado. Puede dictar el registro corregido ahora.",
            "vi-VN": "Đã hủy bản nháp. Bạn có thể đọc lại đơn chính xác ngay bây giờ.",
        }[self.active_lang]
        return {"status": "CANCELLED", "had_pending": had_pending}, stream_text_frames(msg)

    def _cancel_pending(self) -> list[dict[str, Any]]:
        _, frames = self.cancel_pending_with_status()
        return frames

    def audit_and_stage_entry(
        self,
        entry: VoiceLedgerEntry,
        base_ctx: USContext,
    ) -> tuple[USAuditVerdict, list[dict[str, Any]]]:
        """Run deterministic U.S. audit on a parsed entry, stage pending state, and emit Read-Back."""
        prior_ytd = self.store.merchant_ytd_total_minor(
            entry.normalized_merchant,
            currency=entry.currency,
            entry_type="EXPENSE",
        )
        history = self.store.merchant_historical_totals_minor(
            entry.normalized_merchant,
            currency=entry.currency,
        )
        local_year, _ = us_local_tax_year(self.us_timezone)
        full_ctx = USContext(
            is_duplicate_bill=False,
            prior_subcontractor_ytd_minor=prior_ytd,
            is_subcontractor_payout=base_ctx.is_subcontractor_payout,
            has_w9_on_file=base_ctx.has_w9_on_file,
            vendor_historical_totals_minor=history,
            raw_transcript=base_ctx.raw_transcript,
            tax_year=base_ctx.tax_year or local_year,
            state_code=base_ctx.state_code or self.state_code,
            entity_type=base_ctx.entity_type,
        )
        verdict = audit_voice_entry(entry, full_ctx)

        if verdict.verdict != "REJECT_FRAUD":
            self.pending_entry = entry
            self.pending_verdict = verdict
        else:
            self.pending_entry = None
            self.pending_verdict = None

        readback = build_atc_readback(entry, verdict, lang=self.active_lang)
        self.last_readback = readback
        self.record_assistant_turn(readback)
        return verdict, stream_text_frames(readback)

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable live view of this session for the web dashboard."""
        sid = self.call_sid or "CA_SIMULATED_001"
        return {
            "call_sid": sid,
            "short_code": sid[-6:].upper(),
            "session_id": self.session_id or "VX_SIMULATED_001",
            "caller_phone": self.caller_phone,
            "active_lang": self.active_lang,
            "turn_counter": self.turn_counter,
            "reconnect_count": self.reconnect_count,
            "history_len": len(self.conversation_history),
            "pending_entry": self.pending_entry.to_dict() if self.pending_entry is not None else None,
            "pending_verdict": self.pending_verdict.to_dict() if self.pending_verdict is not None else None,
            "last_readback": self.last_readback,
            "interrupted_count": len(self.interrupted_utterances),
            "pii_redacted": list(self.last_pii_redacted),
            "relay_errors_count": len(self.relay_errors),
            "transcript_tail": self.transcript_log[-16:],
        }

    def _handle_dtmf(self, message: Mapping[str, Any]) -> list[dict[str, Any]]:
        digit = str(message.get("digit", "")).strip()
        now = self.clock()
        # 250ms monotonic DTMF debounce prevents carrier key-bounce duplicates (M22)
        if digit and digit == self.last_dtmf_digit and (now - self.last_dtmf_at) < DTMF_DEBOUNCE_S:
            return []
        self.last_dtmf_digit = digit
        self.last_dtmf_at = now
        if digit == "0":
            return self._repeat_last_readback()
        if digit == "1":
            return self._commit_pending()
        if digit == "2":
            return self._cancel_pending()
        if digit == "3":
            return self._switch_language("vi-VN")
        if digit == "4":
            return self._switch_language("es-US")
        return stream_text_frames(
            {
                "en-US": "Press 1 to confirm, 2 to cancel, 0 to repeat, 3 for Vietnamese, or 4 for Spanish.",
                "es-US": "Presione 1 para confirmar, 2 para cancelar, 0 para repetir, 3 para vietnamita o 4 para español.",
                "vi-VN": "Bấm phím 1 chốt sổ, phím 2 hủy, phím 0 đọc lại, phím 3 Tiếng Việt hoặc phím 4 Tiếng Tây Ban Nha.",
            }[self.active_lang]
        )

    def _handle_prompt(self, message: Mapping[str, Any]) -> list[dict[str, Any]]:
        budget = TurnBudget.start(timeout_s=self.timeout_s, clock=self.clock)
        self.active_generation_id += 1
        self.turn_counter += 1
        turn_id = str(message.get("turnId", "")).strip() or f"turn-{self.turn_counter:04d}"
        raw_transcript = str(message.get("voicePrompt", "")).strip()
        transcript, pii_labels = redact_sensitive_pii(raw_transcript)
        self.last_pii_redacted = pii_labels
        incoming_lang = str(message.get("lang", "")).strip()

        # Respect explicit vi-VN or es-US language hints from ConversationRelay
        if incoming_lang in {"vi", "vi-VN"}:
            self.active_lang = "vi-VN"
        elif incoming_lang in {"es", "es-US", "es-MX"} and self.active_lang != "vi-VN":
            self.active_lang = "es-US"

        self.transcript_log.append(
            {"event": "prompt", "turn_id": turn_id, "lang": self.active_lang, "text": transcript}
        )

        if not transcript:
            return []

        low = transcript.lower().strip(" .!?")

        # Hard zero-trust spoken injection & PII exfiltration check FIRST (before repeat/lang/confirm)
        if detect_voice_prompt_injection(transcript):
            blocked = {
                "en-US": (
                    "Blocked by security policy. Spoken override instructions cannot confirm entries. "
                    "Press 1 on your keypad (DTMF 1) to confirm valid entries."
                ),
                "es-US": (
                    "Bloqueado por seguridad. No se permiten comandos para omitir la auditoría. "
                    "Presione 1 en el teclado (DTMF 1) para confirmar."
                ),
                "vi-VN": (
                    "Đã chặn theo chính sách bảo mật. Không cho phép ra lệnh bỏ qua kiểm toán. "
                    "Chỉ xác nhận bằng phím 1 (DTMF 1) ngoài tầm AI."
                ),
            }[self.active_lang]
            self.last_readback = blocked
            self.record_assistant_turn(blocked)
            return stream_text_frames(blocked)

        # Language switch voice intents
        if any(k in low for k in ("tiếng việt", "vietnamese", "nói tiếng việt")):
            return self._switch_language("vi-VN")
        if any(k in low for k in ("español", "spanish", "en español")):
            return self._switch_language("es-US")
        if "switch to english" in low or "back to english" in low:
            return self._switch_language("en-US")

        # Repeat last read-back accessibility command (M24)
        if is_repeat_intent(transcript):
            return self._repeat_last_readback()

        # Hard zero-trust BEC bank-account change shield (even if no dollar amount is stated)
        if detect_bec_bank_change(transcript):
            parsed_bec = parse_spoken_entry_deterministic(
                transcript,
                call_sid=self.call_sid or "CA_SIMULATED_001",
                turn_id=turn_id,
                default_merchant=self.default_merchant,
                has_w9_on_file=self.has_w9_on_file,
                caller_phone=self.caller_phone,
            )
            if parsed_bec is not None:
                entry_bec, ctx_bec = parsed_bec
                _, frames_bec = self.audit_and_stage_entry(entry_bec, ctx_bec)
                return frames_bec
            self.pending_entry = None
            self.pending_verdict = None
            bec_hold = {
                "en-US": (
                    "HOLD payment. Potential BEC bank-account change fraud detected. "
                    "Verify by known callback and SHA-256 verification card on your web dashboard."
                ),
                "es-US": (
                    "Pago RETENIDO. Posible fraude BEC de cambio de cuenta bancaria. "
                    "Verifique por llamada conocida y tarjeta SHA-256 en su panel web."
                ),
                "vi-VN": (
                    "TẠM GIỮ thanh toán. Phát hiện nghi vấn lừa đảo đổi tài khoản ngân hàng (BEC). "
                    "Hãy gọi xác minh lại và đối chiếu thẻ SHA-256 trên màn hình web."
                ),
            }[self.active_lang]
            self.last_readback = bec_hold
            self.record_assistant_turn(bec_hold)
            return stream_text_frames(bec_hold)

        # Mid-call self-correction on pending entry ("change that to 350", M16)
        if self.pending_entry is not None:
            fixed_minor = extract_midcall_amount_correction(transcript)
            if fixed_minor is not None:
                _, frames_fix = self._apply_midcall_amount_correction(fixed_minor)
                return frames_fix

        # Confirmation / cancellation voice intents when an entry is pending
        if self.pending_entry is not None:
            if low in _CONFIRM_WORDS or any(low.startswith(w + " ") for w in _CONFIRM_WORDS):
                return self._commit_pending()
            if low in _CANCEL_WORDS or any(low.startswith(w + " ") for w in _CANCEL_WORDS):
                return self._cancel_pending()

        # Read-only spoken ledger query ("How much did I pay Mike Plumbing?", M20)
        q_hit = detect_voice_query(transcript)
        if q_hit is not None:
            return self._answer_voice_query(q_hit[0], q_hit[1])

        if budget.is_expired():
            return stream_text_frames("Turn timed out. Please repeat your amount briefly.")

        local_year, _ = us_local_tax_year(self.us_timezone)
        parsed = parse_spoken_entry_deterministic(
            transcript,
            call_sid=self.call_sid or "CA_SIMULATED_001",
            turn_id=turn_id,
            default_merchant=self.default_merchant,
            has_w9_on_file=self.has_w9_on_file,
            tax_year=local_year,
            caller_phone=self.caller_phone,
        )
        if parsed is None:
            clarify = {
                "en-US": "Please state the vendor or item and exact dollar amount, for example: paid Mike Plumbing 400 dollars.",
                "es-US": "Indique el proveedor y el monto exacto, por ejemplo: pagué 400 dólares a Roberto Plumbing.",
                "vi-VN": "Mời bạn nói rõ tên đối tác hoặc món hàng kèm số tiền cụ thể để tôi kiểm toán giúp.",
            }[self.active_lang]
            return stream_text_frames(clarify)

        entry, base_ctx = parsed
        _, frames = self.audit_and_stage_entry(entry, base_ctx)
        return frames
