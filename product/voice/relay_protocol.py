"""Twilio ConversationRelay Protocol State Machine & Hardened TwiML Builder.

Pure Python stdlib (zero external dependencies) implementing:
  - Noise-hardened TwiML (<ConversationRelay> with welcomeGreetingInterruptible="any",
    interruptSensitivity="low", ignoreBackchannel="true", echoPromptFiltering="true",
    dtmfDetection="true", non-PCI domain hints, and pre-declared <Language> blocks for en-US, es-US, vi-VN).
  - Full WebSocket JSON event lifecycle: setup, prompt (with ambient-noise filler filtering),
    text streaming tokens (with interruptible=False on critical write confirmations & BEC alerts),
    interrupt (barge-in cancellation with sub-250ms road-noise/cab-echo spike guard),
    dtmf (1=confirm, 2=cancel, 0=repeat, 3=vi-VN, 4=es-US), dynamic language
    switching, and clean {"type": "end"} teardown on goodbye.
  - Natural multi-item pending queue (list 5+ items across turns or in one breath
    without overwriting earlier drafts), multi-turn slot filling, per-vendor W-9
    commands, mid-call amount/payment edits, voice undo (Credit Memo), and
    quarterly estimated tax queries.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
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
    parse_spoken_entries_deterministic,
    parse_spoken_entry_deterministic,
)
from product.core.us_market_utils import (
    canonical_merchant_key,
    detect_payment_method,
    format_code_for_tts,
    is_1099_nec_eligible_rail,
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
    is_ambient_noise_prompt,
    is_short_noise_interrupt,
    sanitize_for_tts,
)

DEFAULT_DOMAIN_HINTS = (
    "1099-NEC,1099-K,Schedule C,W-9,Zelle,Venmo,Cash App,PayPal,Home Depot,Lowe's,Ace Hardware,Pilot,Love's,"
    "DEF,IFTA,retainage,tip,mileage,credit card,check,cash,acrylic,gel,plumbing,nail salon,copper,drywall,"
    "invoice,subtotal,confirm,cancel,repeat,undo,goodbye"
)
DEFAULT_WELCOME_GREETING = (
    "LedgerVoice AI, your automated bookkeeping assistant. "
    "Call logged. Speak your bills or sales, press 3 for Vietnamese, or 4 for Spanish."
)
DEFAULT_VI_TTS_PROVIDER = "google"
DEFAULT_VI_TTS_VOICE = "vi-VN-Wavenet-A"
ALLOWED_VI_TTS_PROVIDERS = frozenset({"google", "elevenlabs"})
_FORBIDDEN_VI_VOICE_TOKENS = ("multilingual_v2", "multilingual-v2", "multilingual v2")
MAX_CONVERSATION_HISTORY = 12
MAX_PENDING_QUEUE_ITEMS = 20
DUPLICATE_ENTRY_WINDOW_S = 45.0
DTMF_DEBOUNCE_S = 0.25
_EXPLICIT_REPEAT_RE = re.compile(
    r"\b(?:another|second|again|duplicate|one more|two of|thêm một|lần nữa|cái nữa|otro|otra vez|segundo)\b",
    re.IGNORECASE,
)

_CONFIRM_WORDS = frozenset(
    {
        "confirm", "yes", "yep", "correct", "save", "lock", "lock all", "confirm all",
        "save all", "that's all confirm", "confirmar", "confirmar todo", "sí", "si",
        "xác nhận", "đồng ý", "lưu", "chốt", "chốt sổ", "chốt hết", "lưu hết", "xác nhận hết",
    }
)
_CANCEL_WORDS = frozenset(
    {
        "cancel", "no", "nope", "discard", "cancel all", "clear all",
        "cancelar", "cancelar todo", "hủy", "hủy hết", "bỏ qua", "xóa nháp",
    }
)
_REPEAT_PHRASES = (
    "repeat", "say that again", "didn't catch", "did not catch", "read back", "read again",
    "đọc lại", "doc lai", "nhắc lại", "nhac lai", "nói lại", "noi lai",
    "repetir", "repita", "otra vez",
)
_HELP_GREETING_RE = re.compile(
    r"^(?:hi|hello|hey|good\s+(?:morning|afternoon|evening)|help|what\s+can\s+you\s+do|how\s+does\s+this\s+work"
    r"|xin\s+chao|chao\s+(?:ban|em|anh)|giup\s+toi|lam\s+duoc\s+gi|huong\s+dan"
    r"|hola|buenos\s+dias|buenas\s+tardes|ayuda|que\s+puedes\s+hacer|como\s+funciona)\b",
    re.IGNORECASE,
)
_GOODBYE_RE = re.compile(
    r"^(?:(?:thanks|thank\s+you|okay|ok|all\s+done|that'?s\s+all|that'?s\s+it|nothing\s+else)[,\s.]*)?"
    r"(?:goodbye|good\s+bye|bye|see\s+you|hang\s+up|end\s+call|that'?s\s+all\s+for\s+today|all\s+done"
    r"|cam\s+on[,\s]*(?:tam\s+biet|xong\s+roi|tat\s+may|het\s+roi)?|tam\s+biet|tat\s+may|het\s+roi\s+nhe"
    r"|gracias[,\s]*(?:adios|hasta\s+luego|es\s+todo)?|adios|hasta\s+luego|es\s+todo)\b",
    re.IGNORECASE,
)
_REMOVE_LAST_RE = re.compile(
    r"\b(?:remove|delete|drop|scratch)\s+(?:the\s+)?(?:last|previous)\s*(?:one|item|entry)?\b"
    r"|\b(?:xoa|bo)\s+(?:muc|don|khoan)\s*(?:vua\s+(?:doc|them)|cuoi)\b"
    r"|\b(?:quitar|eliminar|borrar)\s+el\s+ultimo\b",
    re.IGNORECASE,
)
_UNDO_CONFIRMED_RE = re.compile(
    r"\b(?:undo|reverse|void|credit\s+memo)\s+(?:my\s+|the\s+)?(?:last|previous|latest)\s*(?:one|entry|record|payout|transaction)?\b"
    r"|\b(?:hoan\s+tac|dao\s+but\s+toan|huy\s+don)\s*(?:vua\s+chot|vua\s+roi|gan\s+nhat|cuoi)?\b"
    r"|\b(?:revertir|anular|deshacer)\s+(?:el\s+)?ultimo\s*(?:registro|pago)?\b",
    re.IGNORECASE,
)
_W9_SET_RE = re.compile(
    r"\b(?:got|received|collected|have|mark)\s+(?:a\s+|the\s+)?(?:signed\s+)?(?:form\s+)?w-?9\s+(?:from|for|on\s+file\s+for)\s+([A-Za-z0-9 '&.-]{2,50})"
    r"|\bmark\s+([A-Za-z0-9 '&.-]{2,50}?)\s+(?:as\s+)?(?:having\s+)?w-?9(?:\s+(?:received|on\s+file))?"
    r"|\b(?:da\s+nhan|da\s+thu|co|danh\s+dau)\s+(?:mau\s+)?w-?9\s+(?:cua|tu|cho)\s+([A-Za-z0-9 '&.-]{2,50})"
    r"|\b(?:recibi|tengo|marcar)\s+(?:el\s+)?w-?9\s+de\s+([A-Za-z0-9 '&.-]{2,50})",
    re.IGNORECASE,
)
_W9_QUERY_RE = re.compile(
    r"\b(?:do\s+(?:we|i)\s+have|is\s+there|check)\s+(?:a\s+)?(?:form\s+)?w-?9\s+(?:for|from|on\s+file\s+for)\s+([A-Za-z0-9 '&.-]{2,50})"
    r"|\b(?:da\s+co|kiem\s+tra)\s+(?:mau\s+)?w-?9\s+(?:cua|cho)\s+([A-Za-z0-9 '&.-]{2,50})"
    r"|\b(?:tenemos|tengo)\s+(?:el\s+)?w-?9\s+de\s+([A-Za-z0-9 '&.-]{2,50})",
    re.IGNORECASE,
)
_TAX_RESERVE_QUERY_RE = re.compile(
    r"\b(?:quarterly\s+(?:estimated\s+)?tax(?:es)?|tax\s+reserve|set\s+aside\s+for\s+tax(?:es)?|how\s+much\s+tax(?:es)?\s+(?:do\s+i\s+owe|should\s+i\s+(?:save|set\s+aside)))"
    r"|\b(?:thue\s+(?:tam\s+tinh|hang\s+quy|quy)|de\s+danh\s+(?:bao\s+nhieu\s+)?(?:tien\s+)?thue)"
    r"|\b(?:impuestos?\s+trimestral(?:es)?|cuanto\s+(?:aparto|reservo)\s+para\s+impuestos?)\b",
    re.IGNORECASE,
)
_MIDCALL_CORRECTION_RE = re.compile(
    r"\b(?:change\s+(?:that|it|the\s+amount|the\s+last\s+one)?\s*to|make\s+(?:that|it)\s+|actually\s+(?:it'?s\s+|make\s+it\s+)?|wait[,\s]+(?:no[,\s]+)?(?:change|make|it'?s)?\s*(?:to\s+)?|no[,\s]+(?:it'?s|make\s+it)\s+"
    r"|doi\s+(?:lai\s+)?thanh|sua\s+(?:lai\s+)?thanh|nham[,\s]+(?:doi|sua)?\s*thanh|cambiar\s+a)\s*\$?(\d[\d,]*(?:\.\d{1,2})?)\b",
    re.IGNORECASE,
)
_MIDCALL_PAYMENT_FIX_RE = re.compile(
    r"\b(?:actually|wait|change|make\s+it|paid\s+that|no[,\s]+(?:that\s+was|it\s+was)|sua|doi|tra\s+bang|en\s+realidad|fue)\b.{0,35}"
    r"\b(credit\s+card|debit\s+card|visa|mastercard|amex|zelle|venmo|paypal|cash\s*app|check|cheque|cash|ach|wire|the\s+tin\s+dung|tien\s+mat|bang\s+sec|tarjeta\s+de\s+credito|efectivo)\b",
    re.IGNORECASE,
)
_PARTIAL_MERCHANT_RE = re.compile(
    r"\b(?:paid|pay|billed|sold\s+to|bought\s+(?:from|at)|spent\s+at|tra(?:\s+tho|\s+cho)?|mua\s+(?:o|tai|tu)|chi\s+cho|pague\s+a|compre\s+en)\s+"
    r"([A-ZÀ-Ỹa-zà-ỹ][A-Za-zÀ-ỹ0-9'& -]{2,36})$",
    re.IGNORECASE,
)
_VOICE_QUERY_VENDOR_RE = re.compile(
    r"(?:how\s+much\s+(?:have\s+i|did\s+i|we)\s+(?:paid|pay|spend|spent)\s+(?:to\s+|for\s+|on\s+)?(.{2,60}?)(?:\s+(?:this\s+year|so\s+far|ytd|total))?\??$"
    r"|(?:ytd|total|1099)\s+(?:for|to|status\s+for)\s+(.{2,60}?)\??$"
    r"|(?:nam\s+nay|tong\s+cong|da)\s+(?:tra|chi)\s+(?:cho\s+)?(.{2,60}?)\s+(?:bao\s+nhieu|may\s+do)"
    r"|cuanto\s+(?:pague|he\s+pagado)\s+a\s+(.{2,60}?)\??$)",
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


def is_help_or_greeting(transcript: str) -> bool:
    """Return True if caller greets or asks what the hotline can do without stating an amount (U04)."""
    folded = fold_vietnamese_ascii(transcript).strip(" ?.!,")
    if not folded or any(ch.isdigit() for ch in folded) or "$" in transcript:
        return False
    return _HELP_GREETING_RE.search(folded) is not None and len(folded.split()) <= 10


def is_goodbye_intent(transcript: str) -> bool:
    """Return True if caller is politely ending the call (U06)."""
    folded = fold_vietnamese_ascii(transcript).strip(" ?.!,")
    if not folded or any(ch.isdigit() for ch in folded) or "$" in transcript:
        return False
    return _GOODBYE_RE.search(folded) is not None and len(folded.split()) <= 9


def is_remove_last_intent(transcript: str) -> bool:
    """Return True if caller asks to remove only the most recently queued draft item (U09)."""
    folded = fold_vietnamese_ascii(transcript).strip(" ?.!,")
    return bool(folded) and _REMOVE_LAST_RE.search(folded) is not None


def is_undo_last_confirmed_intent(transcript: str) -> bool:
    """Return True if caller asks to reverse the last confirmed ledger entry via Credit Memo (U09)."""
    folded = fold_vietnamese_ascii(transcript).strip(" ?.!,")
    return bool(folded) and _UNDO_CONFIRMED_RE.search(folded) is not None


def detect_w9_intent(transcript: str) -> tuple[str, str] | None:
    """Detect per-vendor W-9 query ('query', vendor) or set ('set', vendor) intent (U08)."""
    folded = fold_vietnamese_ascii(transcript).strip(" ?.!,")
    if not folded or "w9" not in folded.replace("-", ""):
        return None
    # Check question/query intent FIRST so "Do we have a W-9 for X?" never triggers set!
    m_q = _W9_QUERY_RE.search(folded)
    if m_q is not None:
        cand = next((g for g in m_q.groups() if g and g.strip()), "")
        cleaned = cand.strip(" ?.,")
        if cleaned:
            return ("query", cleaned)
    m_set = _W9_SET_RE.search(folded)
    if m_set is not None:
        cand = next((g for g in m_set.groups() if g and g.strip()), "")
        cleaned = cand.strip(" ?.,")
        if cleaned:
            return ("set", cleaned)
    return None


def is_tax_reserve_query(transcript: str) -> bool:
    """Return True if caller asks about quarterly estimated tax reserve (U12)."""
    folded = fold_vietnamese_ascii(transcript).strip(" ?.!,")
    return bool(folded) and _TAX_RESERVE_QUERY_RE.search(folded) is not None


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


def extract_midcall_payment_correction(transcript: str) -> str | None:
    """Extract corrected payment method if caller says 'actually by credit card' while pending (U09)."""
    folded = fold_vietnamese_ascii(transcript)
    if not folded or _MIDCALL_PAYMENT_FIX_RE.search(folded) is None:
        return None
    pm = detect_payment_method(folded)
    return pm if pm != "unspecified" else None


def extract_partial_merchant_slot(transcript: str) -> dict[str, str] | None:
    """Extract vendor + intent when caller states a merchant without a dollar amount yet (U09)."""
    clean = " ".join(transcript.strip().split()).strip(" .!?,")
    if not clean or any(ch.isdigit() for ch in clean) or "$" in clean:
        return None
    if len(clean.split()) > 10:
        return None
    folded = fold_vietnamese_ascii(clean)
    m = _PARTIAL_MERCHANT_RE.search(clean)
    if m is None:
        return None
    merchant = m.group(1).strip(" .!?,")
    if len(merchant) < 3 or merchant.lower() in {"yesterday", "today", "tomorrow", "hom qua", "hom nay"}:
        return None
    # Trim trailing time/filler words like "yesterday" / "today"
    merchant = re.sub(r"\s+(?:yesterday|today|this\s+morning|last\s+night|hom\s+qua|hom\s+nay|ayer|hoy)$", "", merchant, flags=re.IGNORECASE).strip()
    if len(merchant) < 3:
        return None
    is_sale = any(tok in folded for tok in ("sold", "billed", "ban ", "vend")) and not any(
        tok in folded for tok in ("paid", "pay", "bought", "spent", "tra ", "mua ", "pague")
    )
    pm = detect_payment_method(folded)
    return {
        "merchant": merchant[:80],
        "entry_type": "SALE" if is_sale else "EXPENSE",
        "payment_method": pm,
    }


def detect_voice_query(transcript: str) -> tuple[str, str] | None:
    """Detect read-only voice ledger query ('vendor', name), ('tax_reserve', ''), or ('summary', '') (M20/U12)."""
    folded = fold_vietnamese_ascii(transcript).strip(" ?.!")
    if not folded:
        return None
    if is_tax_reserve_query(folded):
        return ("tax_reserve", "")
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
        'welcomeGreetingInterruptible="any" '
        f'applicationReconnect="{reconnect_attr}" '
        'interruptSensitivity="low" '
        'ignoreBackchannel="true" '
        'echoPromptFiltering="true" '
        'dtmfDetection="true" '
        f'hints="{hints_safe}">\n'
        '      <Language code="en-US" transcriptionProvider="deepgram" speechModel="nova-3-general" ttsProvider="google" voice="en-US-Neural2-F" />\n'
        '      <Language code="es-US" transcriptionProvider="deepgram" speechModel="nova-3-general" ttsProvider="google" voice="es-US-Neural2-A" />\n'
        f'      <Language code="vi-VN" transcriptionProvider="deepgram" speechModel="nova-3-general" ttsProvider="{vi_prov_safe}" voice="{vi_voice_safe}" />'
        f"{params_block}\n"
        "    </ConversationRelay>\n"
        "  </Connect>\n"
        "</Response>\n"
    )


def build_fallback_relay_twiml(
    websocket_url: str,
    *,
    terminal_action_url: str,
    vi_tts_provider: str = DEFAULT_VI_TTS_PROVIDER,
    vi_tts_voice: str = DEFAULT_VI_TTS_VOICE,
) -> str:
    """Build secondary provider-failover ConversationRelay TwiML (Google STT + Amazon Polly, U02)."""
    url_safe = xml_escape(websocket_url.strip(), quote=True)
    act_safe = xml_escape(terminal_action_url.strip(), quote=True)
    vi_prov, vi_voice = validate_vi_tts_voice(vi_tts_provider, vi_tts_voice)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<Response>\n"
        f'  <Connect action="{act_safe}" method="POST">\n'
        f'    <ConversationRelay url="{url_safe}" '
        'welcomeGreeting="Reconnected on backup audio. Continue your bill or press 1 to confirm." '
        'welcomeGreetingInterruptible="any" '
        'applicationReconnect="true" '
        'interruptSensitivity="low" '
        'ignoreBackchannel="true" '
        'echoPromptFiltering="true" '
        'dtmfDetection="true">\n'
        '      <Language code="en-US" transcriptionProvider="google" speechModel="telephony" ttsProvider="amazon" voice="Joanna-Neural" />\n'
        '      <Language code="es-US" transcriptionProvider="google" speechModel="telephony" ttsProvider="amazon" voice="Lupe-Neural" />\n'
        f'      <Language code="vi-VN" transcriptionProvider="google" ttsProvider="{xml_escape(vi_prov, quote=True)}" voice="{xml_escape(vi_voice, quote=True)}" />\n'
        "    </ConversationRelay>\n"
        "  </Connect>\n"
        "</Response>\n"
    )


def stream_text_frames(
    text: str,
    *,
    max_chars: int = DEFAULT_MAX_TTS_CHARS,
    chunk_words: int = 6,
    interruptible: bool | None = None,
    preemptible: bool | None = None,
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
        frame: dict[str, Any] = {"type": "text", "token": token, "last": is_last}
        if interruptible is not None:
            frame["interruptible"] = bool(interruptible)
        if preemptible is not None:
            frame["preemptible"] = bool(preemptible)
        frames.append(frame)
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


def build_end_call_frame(handoff_data: str = "") -> dict[str, Any]:
    """Build Twilio ConversationRelay clean teardown frame (U06)."""
    frame: dict[str, Any] = {"type": "end"}
    if handoff_data.strip():
        frame["handoffData"] = handoff_data.strip()[:240]
    return frame


@dataclass
class ConversationRelaySession:
    """Stateful per-call ConversationRelay controller with multi-item batch queue & idempotent ledger."""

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
    pending_queue: list[tuple[VoiceLedgerEntry, USAuditVerdict]] = field(default_factory=list)
    pending_dedupe_ts: dict[tuple[str, int, str, str], float] = field(default_factory=dict)
    pending_partial: dict[str, str] | None = None
    confirmed_in_call: list[dict[str, Any]] = field(default_factory=list)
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
    ignored_noise_prompts: int = 0
    ignored_noise_interrupts: int = 0

    def record_ignored_noise_prompt(self, raw_text: str) -> None:
        """Record a filtered road-noise / filler STT frame without polluting LLM history."""
        self.ignored_noise_prompts += 1
        self.transcript_log.append(
            {
                "event": "prompt_ignored_noise",
                "lang": self.active_lang,
                "text": " ".join(raw_text.strip().split())[:60],
            }
        )

    def _sync_pending_head(self) -> None:
        if self.pending_queue:
            self.pending_entry, self.pending_verdict = self.pending_queue[-1]
        else:
            self.pending_entry = None
            self.pending_verdict = None

    def _pending_queue_total_minor(self, currency: str = "USD") -> int:
        cur = currency.upper()
        return sum(v.computed_total_minor for e, v in self.pending_queue if e.currency.upper() == cur)

    def _queued_1099_ytd_for_vendor(self, normalized_merchant: str, currency: str = "USD") -> int:
        cur = currency.upper()
        total = 0
        for e, v in self.pending_queue:
            if (
                e.normalized_merchant == normalized_merchant
                and e.currency.upper() == cur
                and e.entry_type.upper() == "EXPENSE"
                and is_1099_nec_eligible_rail(e.payment_method)
            ):
                total += v.computed_total_minor
        return total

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

    def _reply_help_greeting(self) -> list[dict[str, Any]]:
        reply = {
            "en-US": (
                "Hi! Tell me one or several bills, sales, or mileage in a row — "
                "I'll audit every dollar and 1099 limit, then press 1 when ready to lock them all."
            ),
            "es-US": (
                "¡Hola! Dicte uno o varios gastos, ventas o millas seguidos — "
                "audito cada dólar y límite 1099, luego presione 1 para sellarlos todos."
            ),
            "vi-VN": (
                "Chào bạn! Cứ đọc liền 1 hoặc nhiều khoản thu chi liên tiếp, "
                "tôi sẽ ghi gom tất cả và kiểm toán rồi bạn bấm phím 1 chốt một lần là xong."
            ),
        }[self.active_lang]
        self.last_readback = reply
        self.record_assistant_turn(reply)
        return stream_text_frames(reply)

    def _reply_goodbye(self) -> list[dict[str, Any]]:
        if self.pending_queue:
            cnt = len(self.pending_queue)
            cur = self.pending_queue[-1][0].currency
            tot_str = format_money_for_speech(self._pending_queue_total_minor(cur), cur)
            warn = {
                "en-US": f"Hold on — you still have {cnt} unsaved item{'s' if cnt > 1 else ''} totaling {tot_str}. Press 1 to lock them first, or press 2 to discard.",
                "es-US": f"Espere — aún tiene {cnt} registro{'s' if cnt > 1 else ''} sin sellar por {tot_str}. Presione 1 para sellar o 2 para cancelar.",
                "vi-VN": f"Khoan đã — bạn còn {cnt} mục nháp tổng {tot_str} chưa khóa sổ. Bấm phím 1 để chốt trước hoặc phím 2 để hủy.",
            }[self.active_lang]
            self.last_readback = warn
            self.record_assistant_turn(warn)
            return stream_text_frames(warn)

        locked_cnt = len(self.confirmed_in_call)
        if locked_cnt > 0:
            locked_tot = sum(int(x.get("amount_minor", 0)) for x in self.confirmed_in_call)
            cur = str(self.confirmed_in_call[-1].get("currency", "USD"))
            tot_str = format_money_for_speech(locked_tot, cur)
            bye = {
                "en-US": f"All set! Locked {locked_cnt} entr{'ies' if locked_cnt > 1 else 'y'} totaling {tot_str} on your verified ledger. Have a great day!",
                "es-US": f"¡Listo! Sellamos {locked_cnt} registro{'s' if locked_cnt > 1 else ''} por {tot_str} en su libro verificado. ¡Buen día!",
                "vi-VN": f"Xong xuôi! Đã khóa {locked_cnt} mục tổng {tot_str} vào sổ kiểm toán bảo mật của bạn. Chúc bạn một ngày tốt lành!",
            }[self.active_lang]
        else:
            bye = {
                "en-US": "Thanks for calling LedgerVoice AI. Your verified ledger is safe. Goodbye!",
                "es-US": "Gracias por llamar a LedgerVoice AI. Su libro verificado está seguro. ¡Adiós!",
                "vi-VN": "Cảm ơn bạn đã gọi LedgerVoice AI. Sổ kiểm toán bảo mật của bạn đã an toàn. Tạm biệt!",
            }[self.active_lang]
        self.last_readback = bye
        self.record_assistant_turn(bye)
        frames = stream_text_frames(bye)
        frames.append(build_end_call_frame(f"goodbye:locked={locked_cnt}"))
        return frames

    def _handle_w9_intent(self, action: str, vendor: str) -> list[dict[str, Any]]:
        if action == "set":
            res = self.store.set_vendor_w9_status(vendor, True)
            reply = {
                "en-US": f"Got it. Marked Form W-9 on file for {res['merchant']}. Future 1099 alerts for them are updated.",
                "es-US": f"Listo. Marcamos el Formulario W-9 archivado para {res['merchant']}.",
                "vi-VN": f"Đã lưu trạng thái có mẫu W-9 trong hồ sơ cho {res['merchant']}. Cảnh báo 1099 đã được cập nhật.",
            }[self.active_lang]
        else:
            has_w9 = self.store.get_vendor_w9_status(vendor)
            if has_w9:
                reply = {
                    "en-US": f"Yes, Form W-9 is on file for {vendor}.",
                    "es-US": f"Sí, el Formulario W-9 de {vendor} está archivado.",
                    "vi-VN": f"Có rồi, hồ sơ mẫu W-9 của {vendor} đã được lưu.",
                }[self.active_lang]
            else:
                reply = {
                    "en-US": f"No Form W-9 on file for {vendor} yet. Collect one before crossing 2,000 dollars to avoid 24 percent backup withholding.",
                    "es-US": f"Aún no tenemos W-9 de {vendor}. Pídalo antes de cruzar 2,000 dólares para evitar retención del 24 por ciento.",
                    "vi-VN": f"Chưa có mẫu W-9 của {vendor}. Nên thu trước mốc 2,000 đô để tránh khấu lưu 24 phần trăm.",
                }[self.active_lang]
        self.last_readback = reply
        self.record_assistant_turn(reply)
        return stream_text_frames(reply)

    def _undo_last_confirmed_entry(self) -> list[dict[str, Any]]:
        target_id = self.store.latest_reversible_entry_id(self.call_sid) or self.store.latest_reversible_entry_id("")
        if target_id is None:
            empty = {
                "en-US": "There is no confirmed entry available to undo.",
                "es-US": "No hay ningún registro confirmado disponible para revertir.",
                "vi-VN": "Chưa có mục đã chốt nào để hoàn tác.",
            }[self.active_lang]
            self.last_readback = empty
            self.record_assistant_turn(empty)
            return stream_text_frames(empty)
        rec_id, full_hash, detail = self.store.record_credit_memo_reversal(
            target_id,
            reason="Owner voice undo request",
            call_sid=self.call_sid or "CA_VOICE_UNDO",
        )
        spaced = format_code_for_tts(full_hash[:8])
        amt_str = format_money_for_speech(int(detail["reversed_amount_minor"]), str(detail["currency"]))
        reply = {
            "en-US": f"Reversed entry {target_id} ({detail['merchant']}, {amt_str}) with immutable Credit Memo {rec_id}, audit code {spaced}.",
            "es-US": f"Revertido registro {target_id} ({detail['merchant']}, {amt_str}) con Nota de Crédito {rec_id}, código {spaced}.",
            "vi-VN": f"Đã đảo mục {target_id} ({detail['merchant']}, {amt_str}) bằng bút toán đảo mã {rec_id}, mã kiểm toán {spaced}.",
        }[self.active_lang]
        self.last_readback = reply
        self.record_assistant_turn(reply)
        return stream_text_frames(reply, interruptible=False)

    def _answer_voice_query(self, kind: str, target: str) -> list[dict[str, Any]]:
        res = self.store.query_vendor_or_summary(target if kind == "vendor" else "")
        if kind == "vendor":
            if res.get("matched") and isinstance(res.get("vendor"), dict):
                v = res["vendor"]
                ytd_str = format_money_for_speech(int(v["ytd_minor"]), "USD")
                pct = int(v["threshold_pct"])
                if v["status"] == "THRESHOLD_REACHED_W9_ON_FILE":
                    status_note_en = "over the 2,000 dollar 1099-NEC limit, W-9 is already on file."
                    status_note_vi = "đã vượt ngưỡng 2,000 đô mẫu 1099-NEC và đã có mẫu W-9."
                elif v["status"] == "EXCEEDED_W9_REQUIRED":
                    status_note_en = "W-9 required now, due February 1, 2027."
                    status_note_vi = "cần thu mẫu W-9 ngay, hạn nộp 1 tháng 2 năm 2027."
                else:
                    status_note_en = f"{pct} percent of the 2,000 dollar 1099-NEC limit."
                    status_note_vi = f"đạt {pct} phần trăm ngưỡng 2,000 đô mẫu 1099-NEC."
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
        elif kind == "tax_reserve":
            s = res.get("summary", {})
            reserve_str = format_money_for_speech(int(s.get("quarterly_tax_reserve_usd_minor", 0)), "USD")
            sales_str = format_money_for_speech(int(s.get("usd_sales_minor", 0)), "USD")
            reply = {
                "en-US": f"Recommended 25 percent quarterly tax reserve is {reserve_str}, based on {sales_str} in verified sales.",
                "es-US": f"Reserva trimestral recomendada del 25 por ciento: {reserve_str}, sobre {sales_str} en ventas verificadas.",
                "vi-VN": f"Mức dự phòng thuế quý 25 phần trăm khuyến nghị là {reserve_str}, tính trên doanh thu đã kiểm toán {sales_str}.",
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
        assert self.pending_queue
        prev, prev_verdict = self.pending_queue.pop()
        self._sync_pending_head()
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
        was_sub = bool(prev_verdict.projected_1099_ytd_minor > 0)
        local_year, _ = us_local_tax_year(self.us_timezone)
        ctx = USContext(
            is_subcontractor_payout=was_sub or corrected.entry_type == "EXPENSE",
            has_w9_on_file=self.has_w9_on_file,
            raw_transcript=corrected.notes,
            tax_year=local_year,
            state_code=self.state_code,
        )
        return self.audit_and_stage_entry(corrected, ctx)

    def _apply_midcall_payment_correction(self, new_payment_method: str) -> tuple[USAuditVerdict, list[dict[str, Any]]]:
        assert self.pending_queue
        prev, prev_verdict = self.pending_queue.pop()
        self._sync_pending_head()
        updated = replace(
            prev,
            turn_id=f"{prev.turn_id}-pm",
            payment_method=new_payment_method,
            notes=f"{prev.notes[:140]} [{new_payment_method}]",
        )
        was_sub = bool(prev_verdict.projected_1099_ytd_minor > 0)
        local_year, _ = us_local_tax_year(self.us_timezone)
        ctx = USContext(
            is_subcontractor_payout=was_sub or updated.entry_type == "EXPENSE",
            has_w9_on_file=self.has_w9_on_file,
            raw_transcript=updated.notes,
            tax_year=local_year,
            state_code=self.state_code,
        )
        return self.audit_and_stage_entry(updated, ctx)

    def remove_pending_item(self, index: int = -1) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Remove a single draft item from the pending queue without wiping earlier drafts."""
        if not self.pending_queue:
            msg = {
                "en-US": "There are no draft items to remove.",
                "es-US": "No hay borradores pendientes para quitar.",
                "vi-VN": "Chưa có mục nháp nào để xóa.",
            }[self.active_lang]
            return {"status": "EMPTY", "remaining": 0}, stream_text_frames(msg)
        idx = index if -len(self.pending_queue) <= index < len(self.pending_queue) else -1
        removed_entry, removed_verdict = self.pending_queue.pop(idx)
        self._sync_pending_head()
        rem = len(self.pending_queue)
        amt_str = format_money_for_speech(removed_verdict.computed_total_minor, removed_entry.currency)
        if rem > 0:
            cur = self.pending_queue[-1][0].currency
            tot_str = format_money_for_speech(self._pending_queue_total_minor(cur), cur)
            msg = {
                "en-US": f"Removed {removed_entry.merchant} ({amt_str}). {rem} item{'s' if rem > 1 else ''} remaining totaling {tot_str}. Keep going or press 1 to confirm.",
                "es-US": f"Quitado {removed_entry.merchant} ({amt_str}). Quedan {rem} por {tot_str}. Siga o presione 1 para confirmar.",
                "vi-VN": f"Đã bỏ mục {removed_entry.merchant} ({amt_str}). Còn {rem} mục tổng {tot_str}. Đọc tiếp hoặc bấm phím 1 chốt.",
            }[self.active_lang]
        else:
            msg = {
                "en-US": f"Removed {removed_entry.merchant} ({amt_str}). Your draft list is now clear.",
                "es-US": f"Quitado {removed_entry.merchant} ({amt_str}). Su lista de borradores está limpia.",
                "vi-VN": f"Đã bỏ mục {removed_entry.merchant} ({amt_str}). Danh sách nháp hiện đang trống.",
            }[self.active_lang]
        self.last_readback = msg
        self.record_assistant_turn(msg)
        return {
            "status": "REMOVED",
            "removed_merchant": removed_entry.merchant,
            "remaining": rem,
        }, stream_text_frames(msg)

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
        partial = str(message.get("utteranceUntilInterrupt", "")).strip()
        raw_dur = message.get("durationUntilInterruptMs", 0)
        try:
            dur_ms = max(0, int(raw_dur or 0))
        except (TypeError, ValueError):
            dur_ms = 0

        if is_short_noise_interrupt(message):
            self.ignored_noise_interrupts += 1
            self.transcript_log.append(
                {
                    "event": "interrupt_ignored_noise",
                    "utterance_until_interrupt": partial,
                    "duration_ms": dur_ms,
                }
            )
            return []

        self.active_generation_id += 1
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
            "en-US": "Switched to English. Speak your bills or sales whenever ready.",
            "es-US": "Cambiado a español. Dicte sus facturas o ventas cuando esté listo.",
            "vi-VN": "Đã chuyển sang Tiếng Việt. Bạn cứ đọc liền các khoản thu chi, xong hết bấm phím 1 để chốt.",
        }[target_lang]
        frames.extend(stream_text_frames(greeting))
        return frames

    def commit_pending_with_receipt(self) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Commit ALL queued pending entries idempotently and return (structured_result, tts_frames)."""
        if not self.pending_queue:
            no_pending = {
                "en-US": "There is no pending entry to confirm. Speak a sale or expense first.",
                "es-US": "No hay ningún registro pendiente. Diga una venta o gasto primero.",
                "vi-VN": "Chưa có đơn nào đang chờ chốt. Mời bạn đọc đơn bán hoặc chi phí trước.",
            }[self.active_lang]
            self.last_commit_result = {"status": "NO_PENDING"}
            return self.last_commit_result, stream_text_frames(no_pending)

        if any(v.verdict == "REJECT_FRAUD" for _, v in self.pending_queue):
            blocked = {
                "en-US": "Cannot confirm a blocked high-risk entry over voice. Review it on your web dashboard.",
                "es-US": "No se puede confirmar un registro bloqueado por riesgo alto. Revíselo en la web.",
                "vi-VN": "Không thể chốt đơn rủi ro cao qua giọng nói. Hãy kiểm tra trên bảng điều khiển web.",
            }[self.active_lang]
            self.pending_queue.clear()
            self._sync_pending_head()
            self.last_readback = ""
            self.last_commit_result = {"status": "BLOCKED_FRAUD"}
            return self.last_commit_result, stream_text_frames(blocked, interruptible=False)

        batch = list(self.pending_queue)
        self.pending_queue.clear()
        self.pending_dedupe_ts.clear()
        self._sync_pending_head()
        self.pending_partial = None
        self.last_readback = ""

        committed: list[dict[str, Any]] = []
        any_created = False
        last_entry = batch[-1][0]
        last_verdict = batch[-1][1]
        last_rec_id = 0
        last_full_hash = ""

        for entry, verdict in batch:
            rec_id, created = self.store.record_entry_idempotent(entry, confirmation_status="CONFIRMED")
            full_hash = self.store.get_entry_hash(rec_id)
            if created:
                any_created = True
                self.confirmed_in_call.append(
                    {
                        "record_id": rec_id,
                        "merchant": entry.merchant,
                        "amount_minor": verdict.computed_total_minor,
                        "currency": entry.currency,
                        "short_hash": full_hash[:8],
                    }
                )
            committed.append(
                {
                    "record_id": rec_id,
                    "created": created,
                    "entry_hash": full_hash,
                    "short_hash": full_hash[:8],
                    "entry": entry,
                    "verdict": verdict,
                }
            )
            last_entry = entry
            last_verdict = verdict
            last_rec_id = rec_id
            last_full_hash = full_hash

        short_hash = last_full_hash[:8]
        total_minor = sum(v.computed_total_minor for _, v in batch)
        self.last_commit_result = {
            "status": "CONFIRMED" if any_created else "DUPLICATE_IGNORED",
            "count": len(committed),
            "total_minor": total_minor,
            "record_id": last_rec_id,
            "record_ids": [int(c["record_id"]) for c in committed],
            "created": any_created,
            "entry_hash": last_full_hash,
            "short_hash": short_hash,
            "entry": last_entry,
            "verdict": last_verdict,
            "committed_records": committed,
        }

        spoken_code = format_code_for_tts(short_hash)
        if not any_created:
            dup_msg = {
                "en-US": f"Already saved as entry {last_rec_id}, audit code {spoken_code}. No duplicate created.",
                "es-US": f"Ya guardado como registro {last_rec_id}, código {spoken_code}. Sin duplicado.",
                "vi-VN": f"Đơn này đã được lưu ở mã {last_rec_id}, mã kiểm toán {spoken_code}, không ghi trùng.",
            }[self.active_lang]
            return self.last_commit_result, stream_text_frames(dup_msg, interruptible=False)

        if len(committed) == 1:
            saved_msg = {
                "en-US": f"Confirmed and locked as entry {last_rec_id}, audit code {spoken_code}. Anything else?",
                "es-US": f"Confirmado en el registro {last_rec_id}, código {spoken_code}. Algo más?",
                "vi-VN": f"Đã chốt và khóa sổ mã {last_rec_id}, mã kiểm toán {spoken_code}. Bạn cần ghi thêm đơn nào không?",
            }[self.active_lang]
        else:
            first_id = int(committed[0]["record_id"])
            tot_str = format_money_for_speech(total_minor, last_entry.currency)
            cnt = len(committed)
            saved_msg = {
                "en-US": f"Confirmed and locked all {cnt} entries totaling {tot_str} (entries {first_id} to {last_rec_id}), audit code {spoken_code}. Anything else?",
                "es-US": f"Confirmados los {cnt} registros por {tot_str} (del {first_id} al {last_rec_id}), código {spoken_code}. Algo más?",
                "vi-VN": f"Đã chốt và khóa cả {cnt} mục, tổng {tot_str} (từ mã {first_id} đến {last_rec_id}), mã kiểm toán {spoken_code}. Bạn cần ghi thêm không?",
            }[self.active_lang]
        self.last_readback = saved_msg
        self.record_assistant_turn(saved_msg)
        return self.last_commit_result, stream_text_frames(saved_msg, interruptible=False)

    def _commit_pending(self) -> list[dict[str, Any]]:
        _, frames = self.commit_pending_with_receipt()
        return frames

    def cancel_pending_with_status(self) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Discard all pending draft entries cleanly and return (status_dict, tts_frames)."""
        had_pending = len(self.pending_queue) > 0
        cleared_count = len(self.pending_queue)
        self.pending_queue.clear()
        self.pending_dedupe_ts.clear()
        self._sync_pending_head()
        self.pending_partial = None
        self.last_readback = ""
        msg = {
            "en-US": "Cancelled. You can speak the corrected entry now.",
            "es-US": "Cancelado. Puede dictar el registro corregido ahora.",
            "vi-VN": "Đã hủy toàn bộ bản nháp. Bạn có thể đọc lại đơn chính xác ngay bây giờ.",
        }[self.active_lang]
        return {"status": "CANCELLED", "had_pending": had_pending, "cleared_count": cleared_count}, stream_text_frames(msg)

    def _cancel_pending(self) -> list[dict[str, Any]]:
        _, frames = self.cancel_pending_with_status()
        return frames

    def _evaluate_entry(self, entry: VoiceLedgerEntry, base_ctx: USContext) -> USAuditVerdict:
        prior_ytd = self.store.merchant_ytd_total_minor(
            entry.normalized_merchant,
            currency=entry.currency,
            entry_type="EXPENSE",
        ) + self._queued_1099_ytd_for_vendor(entry.normalized_merchant, currency=entry.currency)
        history = self.store.merchant_historical_totals_minor(
            entry.normalized_merchant,
            currency=entry.currency,
        )
        local_year, _ = us_local_tax_year(self.us_timezone)
        vendor_has_w9 = (
            base_ctx.has_w9_on_file
            or self.has_w9_on_file
            or self.store.get_vendor_w9_status(entry.normalized_merchant)
        )
        full_ctx = USContext(
            is_duplicate_bill=False,
            prior_subcontractor_ytd_minor=prior_ytd,
            is_subcontractor_payout=base_ctx.is_subcontractor_payout,
            has_w9_on_file=vendor_has_w9,
            vendor_historical_totals_minor=history,
            raw_transcript=base_ctx.raw_transcript,
            tax_year=base_ctx.tax_year or local_year,
            state_code=base_ctx.state_code or self.state_code,
            entity_type=base_ctx.entity_type,
        )
        return audit_voice_entry(entry, full_ctx)

    def _dedupe_key(self, entry: VoiceLedgerEntry, verdict: USAuditVerdict) -> tuple[str, int, str, str]:
        return (
            canonical_merchant_key(entry.normalized_merchant),
            int(verdict.computed_total_minor),
            entry.currency.upper(),
            entry.entry_type.upper(),
        )

    def _find_recent_duplicate_index(
        self,
        entry: VoiceLedgerEntry,
        verdict: USAuditVerdict,
    ) -> int | None:
        """Return index of matching recent queued item to prevent duplicate staging on repeated speech."""
        if _EXPLICIT_REPEAT_RE.search(entry.notes or ""):
            return None
        key = self._dedupe_key(entry, verdict)
        prev_ts = self.pending_dedupe_ts.get(key)
        now = self.clock()
        if prev_ts is None or (now - prev_ts) > DUPLICATE_ENTRY_WINDOW_S:
            return None
        for idx, (queued_e, queued_v) in enumerate(self.pending_queue):
            if self._dedupe_key(queued_e, queued_v) == key:
                return idx
        return None

    def _format_queued_items_list(self, max_named: int = 3) -> str:
        """Format queued items concisely for natural human read-back."""
        parts: list[str] = []
        shown = self.pending_queue[:max_named]
        for e, v in shown:
            amt = format_money_for_speech(v.computed_total_minor, e.currency)
            if self.active_lang == "vi-VN":
                parts.append(f"{e.merchant} {amt}")
            elif self.active_lang == "es-US":
                parts.append(f"{amt} para {e.merchant}")
            else:
                parts.append(f"{amt} for {e.merchant}")
        extra = len(self.pending_queue) - len(shown)
        if extra > 0:
            if self.active_lang == "vi-VN":
                parts.append(f"và {extra} khoản nữa")
            elif self.active_lang == "es-US":
                parts.append(f"y {extra} más")
            else:
                parts.append(f"and {extra} more")
        if len(parts) == 2 and extra == 0:
            joiner = " và " if self.active_lang == "vi-VN" else (" y " if self.active_lang == "es-US" else ", and ")
            return joiner.join(parts)
        return ", ".join(parts)

    def _build_batch_continuation_speech(
        self,
        latest_entry: VoiceLedgerEntry,
        latest_verdict: USAuditVerdict,
        *,
        added_count: int = 1,
    ) -> str:
        """Build warm, conversational multi-item read-back listing recorded items clearly."""
        cnt = len(self.pending_queue)
        cur = latest_entry.currency
        running_total = format_money_for_speech(self._pending_queue_total_minor(cur), cur)
        latest_amt = format_money_for_speech(latest_verdict.computed_total_minor, cur)
        items_list = self._format_queued_items_list(max_named=3)
        codes = {f.code for f in latest_verdict.findings}
        alert_bits: list[str] = []
        if "IRS_1099_NEC_EXCEEDED_NO_W9" in codes:
            alert_bits.append(
                {
                    "en-US": "1099 alert: collect W-9.",
                    "es-US": "Alerta 1099: pida W-9.",
                    "vi-VN": "Cảnh báo 1099: cần thu W-9.",
                }[self.active_lang]
            )
        elif "IRS_1099_NEC_APPROACHING" in codes:
            alert_bits.append(
                {
                    "en-US": "Near 2,000 dollar 1099 limit.",
                    "es-US": "Cerca del límite 1099 de 2,000 dólares.",
                    "vi-VN": "Sắp chạm mốc 2,000 đô mẫu 1099.",
                }[self.active_lang]
            )
        if "PERSONAL_COMMINGLING_REVIEW" in codes:
            alert_bits.append(
                {
                    "en-US": "Note: possible personal expense.",
                    "es-US": "Aviso: posible gasto personal.",
                    "vi-VN": "Lưu ý: có dấu hiệu chi cá nhân.",
                }[self.active_lang]
            )
        alert_txt = (" " + " ".join(alert_bits)) if alert_bits else ""
        if added_count > 1:
            msg = {
                "en-US": (
                    f"Let me see if I got this right — {cnt} items queued totaling {running_total}: "
                    f"{items_list}.{alert_txt} Tell me if anything is off, or press 1 to lock."
                ),
                "es-US": (
                    f"Déjeme confirmar — {cnt} registros por {running_total}: "
                    f"{items_list}.{alert_txt} Dígame si algo está mal o presione 1."
                ),
                "vi-VN": (
                    f"Để em đọc lại nhé — {cnt} khoản tổng {running_total}: "
                    f"{items_list}.{alert_txt} Sai đâu anh báo sửa hoặc bấm phím 1 chốt."
                ),
            }[self.active_lang]
        else:
            msg = {
                "en-US": (
                    f"Added {latest_amt} for {latest_entry.merchant}. {cnt} items queued totaling {running_total}: "
                    f"{items_list}.{alert_txt} Tell me if anything is off, or press 1 to lock."
                ),
                "es-US": (
                    f"Agregado {latest_amt} para {latest_entry.merchant}. {cnt} registros por {running_total}: "
                    f"{items_list}.{alert_txt} Dígame si algo está mal o presione 1."
                ),
                "vi-VN": (
                    f"Đã thêm {latest_entry.merchant} {latest_amt}. {cnt} khoản tổng {running_total}: "
                    f"{items_list}.{alert_txt} Sai đâu báo sửa hoặc bấm phím 1 chốt."
                ),
            }[self.active_lang]
        return sanitize_for_tts(msg, max_chars=260)

    def audit_and_stage_entry(
        self,
        entry: VoiceLedgerEntry,
        base_ctx: USContext,
    ) -> tuple[USAuditVerdict, list[dict[str, Any]]]:
        """Run deterministic U.S. audit on one entry, dedupe recent repeats, append to queue, and emit Read-Back."""
        verdict = self._evaluate_entry(entry, base_ctx)
        self.pending_partial = None

        if verdict.verdict == "REJECT_FRAUD":
            readback = build_atc_readback(entry, verdict, lang=self.active_lang)
            self.last_readback = readback
            self.record_assistant_turn(readback)
            codes = {f.code for f in verdict.findings}
            # Protect critical BEC fraud warnings from being cut off by ambient noise (U05)
            is_bec = "BEC_BANK_CHANGE_SIGNAL" in codes
            return verdict, stream_text_frames(readback, interruptible=False if is_bec else None)

        dup_idx = self._find_recent_duplicate_index(entry, verdict)
        if dup_idx is not None:
            existing_e, existing_v = self.pending_queue[dup_idx]
            if existing_e.payment_method == "unspecified" and entry.payment_method != "unspecified":
                updated_e = replace(existing_e, payment_method=entry.payment_method)
                updated_v = self._evaluate_entry(updated_e, base_ctx)
                self.pending_queue[dup_idx] = (updated_e, updated_v)
                self._sync_pending_head()
                amt_str = format_money_for_speech(updated_v.computed_total_minor, updated_e.currency)
                readback = {
                    "en-US": f"Got it, updated {updated_e.merchant} ({amt_str}) to {entry.payment_method} without duplicating. Keep going, or press 1 to lock.",
                    "es-US": f"Listo, actualicé {updated_e.merchant} ({amt_str}) a {entry.payment_method} sin duplicar. Siga o presione 1.",
                    "vi-VN": f"Đã cập nhật {updated_e.merchant} ({amt_str}) sang {entry.payment_method}, không ghi trùng. Đọc tiếp hoặc bấm phím 1.",
                }[self.active_lang]
                self.last_readback = sanitize_for_tts(readback)
                self.record_assistant_turn(self.last_readback)
                return updated_v, stream_text_frames(self.last_readback)
            amt_str = format_money_for_speech(existing_v.computed_total_minor, existing_e.currency)
            readback = {
                "en-US": f"I already have {amt_str} for {existing_e.merchant} on your list, so I skipped the duplicate. Keep going, or press 1 to lock it in.",
                "es-US": f"Ya tengo {amt_str} para {existing_e.merchant} en su lista, evité el duplicado. Siga o presione 1 para guardar.",
                "vi-VN": f"Em đã có khoản {existing_e.merchant} {amt_str} trong danh sách rồi nên không ghi trùng. Anh đọc tiếp hoặc bấm phím 1 để khóa.",
            }[self.active_lang]
            self.last_readback = sanitize_for_tts(readback)
            self.record_assistant_turn(self.last_readback)
            return existing_v, stream_text_frames(self.last_readback)

        if len(self.pending_queue) < MAX_PENDING_QUEUE_ITEMS:
            self.pending_queue.append((entry, verdict))
        else:
            self.pending_queue[-1] = (entry, verdict)
        self.pending_dedupe_ts[self._dedupe_key(entry, verdict)] = self.clock()
        self._sync_pending_head()

        if len(self.pending_queue) == 1:
            readback = build_atc_readback(entry, verdict, lang=self.active_lang)
        else:
            readback = self._build_batch_continuation_speech(entry, verdict, added_count=1)
        self.last_readback = readback
        self.record_assistant_turn(readback)
        return verdict, stream_text_frames(readback)

    def audit_and_stage_batch(
        self,
        parsed_items: Sequence[tuple[VoiceLedgerEntry, USContext]],
    ) -> tuple[USAuditVerdict, list[dict[str, Any]]]:
        """Audit and stage 1..N entries extracted from a single multi-item utterance without losing or duplicating."""
        if not parsed_items:
            raise ValueError("parsed_items must not be empty")
        if len(parsed_items) == 1:
            return self.audit_and_stage_entry(parsed_items[0][0], parsed_items[0][1])

        self.pending_partial = None
        staged_count = 0
        skipped_dups = 0
        last_entry = parsed_items[-1][0]
        last_verdict: USAuditVerdict | None = None
        blocked_verdict: USAuditVerdict | None = None
        blocked_entry: VoiceLedgerEntry | None = None

        for entry, base_ctx in parsed_items:
            verdict = self._evaluate_entry(entry, base_ctx)
            if verdict.verdict == "REJECT_FRAUD":
                blocked_verdict = verdict
                blocked_entry = entry
                continue
            dup_idx = self._find_recent_duplicate_index(entry, verdict)
            if dup_idx is not None:
                skipped_dups += 1
                last_entry, last_verdict = self.pending_queue[dup_idx]
                continue
            if len(self.pending_queue) < MAX_PENDING_QUEUE_ITEMS:
                self.pending_queue.append((entry, verdict))
                self.pending_dedupe_ts[self._dedupe_key(entry, verdict)] = self.clock()
                staged_count += 1
            last_entry = entry
            last_verdict = verdict

        self._sync_pending_head()

        if staged_count == 0 and blocked_verdict is not None and blocked_entry is not None:
            readback = build_atc_readback(blocked_entry, blocked_verdict, lang=self.active_lang)
            self.last_readback = readback
            self.record_assistant_turn(readback)
            is_bec = any(f.code == "BEC_BANK_CHANGE_SIGNAL" for f in blocked_verdict.findings)
            return blocked_verdict, stream_text_frames(readback, interruptible=False if is_bec else None)

        assert last_verdict is not None
        if staged_count == 0 and skipped_dups > 0:
            cnt = len(self.pending_queue)
            readback = sanitize_for_tts(
                {
                    "en-US": f"Those items are already on your list ({cnt} queued) — no duplicates added. Keep going, or press 1 to lock them in.",
                    "es-US": f"Esos registros ya están en su lista ({cnt} en cola), sin duplicados. Siga o presione 1 para guardar.",
                    "vi-VN": f"Các khoản này đã có sẵn trong danh sách ({cnt} mục), em không ghi trùng. Đọc tiếp hoặc bấm phím 1 để khóa.",
                }[self.active_lang]
            )
            self.last_readback = readback
            self.record_assistant_turn(readback)
            return last_verdict, stream_text_frames(readback)

        if len(self.pending_queue) == 1:
            readback = build_atc_readback(last_entry, last_verdict, lang=self.active_lang)
        else:
            readback = self._build_batch_continuation_speech(last_entry, last_verdict, added_count=staged_count)
        self.last_readback = readback
        self.record_assistant_turn(readback)
        return last_verdict, stream_text_frames(readback)

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable live view of this session (with full multi-item pending queue)."""
        sid = self.call_sid or "CA_SIMULATED_001"
        pending_items = [
            {
                "index": idx,
                "entry": e.to_dict(),
                "verdict": v.to_dict(),
            }
            for idx, (e, v) in enumerate(self.pending_queue)
        ]
        batch_cur = self.pending_queue[-1][0].currency if self.pending_queue else "USD"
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
            "pending_items": pending_items,
            "pending_count": len(self.pending_queue),
            "pending_total_minor": self._pending_queue_total_minor(batch_cur) if self.pending_queue else 0,
            "pending_currency": batch_cur,
            "pending_partial": dict(self.pending_partial) if self.pending_partial else None,
            "confirmed_in_call_count": len(self.confirmed_in_call),
            "last_readback": self.last_readback,
            "interrupted_count": len(self.interrupted_utterances),
            "ignored_noise_prompts": self.ignored_noise_prompts,
            "ignored_noise_interrupts": self.ignored_noise_interrupts,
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

        if is_ambient_noise_prompt(transcript):
            self.record_ignored_noise_prompt(transcript)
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
            return stream_text_frames(bec_hold, interruptible=False)

        # Mid-call self-corrections on the latest pending item (amount, payment method, remove last)
        if self.pending_queue:
            fixed_minor = extract_midcall_amount_correction(transcript)
            if fixed_minor is not None:
                _, frames_fix = self._apply_midcall_amount_correction(fixed_minor)
                return frames_fix
            fixed_pm = extract_midcall_payment_correction(transcript)
            if fixed_pm is not None:
                _, frames_pm = self._apply_midcall_payment_correction(fixed_pm)
                return frames_pm
            if is_remove_last_intent(transcript):
                _, frames_rm = self.remove_pending_item(-1)
                return frames_rm

        # Confirmation / cancellation voice intents when entries are pending
        if self.pending_queue:
            if low in _CONFIRM_WORDS or any(low.startswith(w + " ") for w in _CONFIRM_WORDS):
                return self._commit_pending()
            if low in _CANCEL_WORDS or any(low.startswith(w + " ") for w in _CANCEL_WORDS):
                return self._cancel_pending()

        # Per-vendor W-9 set / query voice commands (U08)
        w9_hit = detect_w9_intent(transcript)
        if w9_hit is not None:
            return self._handle_w9_intent(w9_hit[0], w9_hit[1])

        # Voice Undo / Credit Memo reversal of last confirmed entry (U09)
        if is_undo_last_confirmed_intent(transcript):
            return self._undo_last_confirmed_entry()

        # Polite Goodbye + Call Summary + Clean {"type": "end"} teardown (U06)
        if is_goodbye_intent(transcript):
            return self._reply_goodbye()

        # Friendly Greeting / Help onboarding (U04)
        if is_help_or_greeting(transcript):
            return self._reply_help_greeting()

        # Read-only spoken ledger & quarterly tax queries (M20 / U12)
        q_hit = detect_voice_query(transcript)
        if q_hit is not None:
            return self._answer_voice_query(q_hit[0], q_hit[1])

        if budget.is_expired():
            return stream_text_frames("Turn timed out. Please repeat your amount briefly.")

        # Multi-turn slot filling merge if previous turn captured a vendor without an amount (U09)
        parse_input = transcript
        if self.pending_partial and any(ch.isdigit() for ch in normalize_spoken_money_idioms(transcript)):
            p_merch = self.pending_partial["merchant"]
            p_verb = "Sold to" if self.pending_partial.get("entry_type") == "SALE" else "Paid"
            p_pm = self.pending_partial.get("payment_method", "unspecified")
            pm_suffix = f" by {p_pm}" if p_pm and p_pm != "unspecified" else ""
            parse_input = f"{p_verb} {p_merch} {transcript}{pm_suffix}"

        local_year, _ = us_local_tax_year(self.us_timezone)
        parsed_list = parse_spoken_entries_deterministic(
            parse_input,
            call_sid=self.call_sid or "CA_SIMULATED_001",
            turn_id=turn_id,
            default_merchant=self.default_merchant,
            has_w9_on_file=self.has_w9_on_file,
            tax_year=local_year,
            caller_phone=self.caller_phone,
        )
        if not parsed_list:
            # Check if caller stated a vendor name and paused before giving the amount (U09)
            partial = extract_partial_merchant_slot(transcript)
            if partial is not None:
                self.pending_partial = partial
                ask = {
                    "en-US": f"Got it, {partial['merchant']}. How much was it, and how did you pay?",
                    "es-US": f"Entendido, {partial['merchant']}. Cuánto fue y cómo pagó?",
                    "vi-VN": f"Rồi, {partial['merchant']}. Số tiền bao nhiêu và trả bằng cách nào ạ?",
                }[self.active_lang]
                self.last_readback = ask
                self.record_assistant_turn(ask)
                return stream_text_frames(ask)
            clarify = {
                "en-US": "Please state the vendor or item and exact dollar amount, for example: paid Mike Plumbing 400 dollars.",
                "es-US": "Indique el proveedor y el monto exacto, por ejemplo: pagué 400 dólares a Roberto Plumbing.",
                "vi-VN": "Mời bạn nói rõ tên đối tác hoặc món hàng kèm số tiền cụ thể để tôi kiểm toán giúp.",
            }[self.active_lang]
            return stream_text_frames(clarify)

        _, frames = self.audit_and_stage_batch(parsed_list)
        return frames
