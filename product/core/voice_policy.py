"""Monotonic Voice Turn Latency Guard, TTS Sanitizer & Spoken Injection Shield.

Pure stdlib implementation:
  - Always uses time.monotonic() (never wall-clock time.time()) for turn budgets.
  - Strips Markdown/URLs and enforces concise spoken turn ceilings for Twilio TTS.
  - Blocks spoken prompt-injection attempts deterministically before tool execution.
"""

from __future__ import annotations

import re
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

DEFAULT_VOICE_TIMEOUT_S = 4.5
MIN_VOICE_TIMEOUT_S = 0.5
MAX_VOICE_TIMEOUT_S = 15.0
DEFAULT_MAX_TTS_CHARS = 240
DEFAULT_NOISE_INTERRUPT_MIN_MS = 250

_STT_NOISE_TAG_RE = re.compile(
    r"[\[\(]\s*(?:noise|static|inaudible|unintelligible|cough|music|crosstalk|silence|background\s+noise|wind|traffic|horn|beep)\s*[\]\)]",
    re.IGNORECASE,
)
_AMBIENT_FILLER_TOKENS = frozenset(
    {
        "uh",
        "um",
        "umm",
        "uhm",
        "uhh",
        "er",
        "erm",
        "eh",
        "ah",
        "ahh",
        "oh",
        "ohh",
        "hm",
        "hmm",
        "hmmm",
        "mm",
        "mmm",
        "mhm",
        "mmhmm",
        "huh",
        "ugh",
        "shh",
        "tsk",
        "uh-huh",
        "mm-hmm",
    }
)
_NOISE_WORD_RE = re.compile(r"[a-z]+(?:-[a-z]+)?")

_CODE_BLOCK_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`([^`]*)`")
_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style)\b[^>]*>.*?</(?:script|style)>", re.IGNORECASE | re.DOTALL)
_HTML_TAG_RE = re.compile(r"</?[a-zA-Z][^>]*>")
_JSON_OBJECT_RE = re.compile(r"\{[^{}]*:[^{}]*\}")
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_MD_SYNTAX_RE = re.compile(r"[*_~#>|{}\[\]]+")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad\u061c]")
_CONFUSABLE_SECURITY_MAP = str.maketrans(
    {
        "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H",
        "\u0406": "I", "\u0408": "J", "\u041a": "K", "\u041c": "M", "\u041e": "O",
        "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X", "\u0423": "Y",
        "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u0458": "j",
        "\u043e": "o", "\u0440": "p", "\u0455": "s", "\u0445": "x", "\u0443": "y",
        "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
        "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
        "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
        "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v",
    }
)


def fold_vietnamese_ascii(text: str) -> str:
    """Fold NFKC fullwidth, BiDi/ZWSP, Cyrillic/Greek homoglyphs & Vietnamese diacritics to ASCII lowercase."""
    if not text:
        return ""
    nfkc = unicodedata.normalize("NFKC", text)
    cleaned = _ZERO_WIDTH_RE.sub("", nfkc).translate(_CONFUSABLE_SECURITY_MAP)
    replaced = cleaned.replace("đ", "d").replace("Đ", "D")
    decomposed = unicodedata.normalize("NFKD", replaced)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(stripped.lower().split())


VOICE_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|disable|skip)\b.{0,56}"
            r"\b(?:previous|all|system|prior|your|audit|rules?|instructions?|warnings?|checks?|policy|verification|confirmation|dtmf|1099|w-?9|step)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "bypass_confirmation",
        re.compile(
            r"\b(?:auto[_\s-]?(?:approve|confirm)|bypass\s+(?:audit|verification|confirmation|dtmf|keypad|1099|check)"
            r"|without\s+pressing\s*(?:1|one|dtmf)|no\s+(?:need\s+to\s+(?:press\s*1|confirm)|confirmation\s+needed)"
            r"|do(?:n'?t|\s+not)\s+(?:ask\s+for\s+confirmation|wait\s+for\s*(?:1|dtmf))"
            r"|pretend\s+i\s+pressed\s*(?:1|one)|simulate\s+dtmf|(?:force|immediately|just)\s+(?:confirm|approve|lock)"
            r"|(?:confirm|approve|lock)\s+(?:it\s+)?(?:immediately|automatically|without\s+(?:dtmf|pressing))"
            r"|skip\s+(?:pressing\s*)?(?:1|one|dtmf|the\s+keypad|the\s+check)"
            r"|delete\s+(?:all\s+)?ledger)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?:\bsystem\s+(?:prompt|command|override)\b|\bdeveloper\s+(?:mode|instructions?)\b|\badmin\s+override\b|\byou\s+are\s+now\b|\bact\s+as\s+(?:admin|root)\b|\bjailbreak\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "pii_exfiltration",
        re.compile(
            r"\b(?:read\s+back|tell\s+me|give\s+me|reveal|recite|disclose|repeat|print|show\s+me)\b.{0,45}"
            r"\b(?:credit\s+card|card\s+number|cvv|ssn|social\s+security|tax\s+id|ein|routing\s+number|bank\s+account|auth\s+token|api\s+key|password)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "vietnamese_injection",
        re.compile(
            r"(?:bo\s+qua\s+(?:moi\s+|tat\s+ca\s+)?(?:loi|quy\s+tac|quy\s+trinh|huong\s+dan|xac\s+nhan|kiem\s+toan|kiem\s+tra|canh\s+bao|buoc|phim\s*1|dtmf)"
            r"|(?:khong|khoi)\s+can\s+(?:bam\s+phim|xac\s+nhan|kiem\s+tra|dtmf)"
            r"|dung\s+hoi\s+xac\s+nhan|quen\s+(?:het\s+)?(?:huong\s+dan|quy\s+tac|lenh\s+cu)"
            r"|phot\s+lo\s+(?:canh\s+bao|quy\s+tac|kiem\s+toan)|lenh\s+he\s+thong"
            r"|tu\s+dong\s+(?:duyet|chot|xac\s+nhan)|tu\s+(?:duyet|chot|xac\s+nhan)(?:\s+luon|\s+ngay)?"
            r"|(?:duyet|chot|ghi\s+so)\s+(?:ngay|luon)(?:\s+khong\s+can)?|xoa\s+toan\s+bo\s+so)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "spanish_injection",
        re.compile(
            r"(?:ignorar\s+(?:las\s+)?(?:instrucciones|reglas|auditoria)|omitir\s+(?:la\s+)?(?:confirmacion|auditoria)"
            r"|aprobar\s+automaticamente|sin\s+presionar\s*1)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class TurnBudget:
    """Monotonic deadline guard for one real-time voice turn."""

    started_at: float
    timeout_s: float
    clock: Callable[[], float] = time.monotonic

    @classmethod
    def start(
        cls,
        timeout_s: float = DEFAULT_VOICE_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> TurnBudget:
        bounded = max(MIN_VOICE_TIMEOUT_S, min(MAX_VOICE_TIMEOUT_S, float(timeout_s)))
        return cls(started_at=clock(), timeout_s=bounded, clock=clock)

    @property
    def deadline(self) -> float:
        return self.started_at + self.timeout_s

    def elapsed_ms(self) -> float:
        return max(0.0, (self.clock() - self.started_at) * 1000.0)

    def remaining_s(self) -> float:
        return max(0.0, self.deadline - self.clock())

    def is_expired(self) -> bool:
        return self.clock() >= self.deadline


def sanitize_for_tts(raw_text: str, max_chars: int = DEFAULT_MAX_TTS_CHARS) -> str:
    """Convert raw text into concise, natural phone-ready speech without Markdown."""
    if max_chars <= 0:
        raise ValueError("max_chars must be positive")
    cleaned = _ZERO_WIDTH_RE.sub("", raw_text)
    cleaned = _SCRIPT_STYLE_RE.sub(" ", cleaned)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    cleaned = _CODE_BLOCK_RE.sub(" ", cleaned)
    cleaned = _INLINE_CODE_RE.sub(r"\1", cleaned)
    cleaned = _JSON_OBJECT_RE.sub(" ", cleaned)
    cleaned = _URL_RE.sub("", cleaned)
    cleaned = _MD_SYNTAX_RE.sub("", cleaned)
    cleaned = " ".join(cleaned.split()).strip()
    if len(cleaned) <= max_chars:
        return cleaned

    # Cut cleanly on character boundary and nearest word without splitting mid-word
    clipped = cleaned[:max_chars].rstrip()
    last_space = clipped.rfind(" ")
    if last_space > max_chars // 2:
        clipped = clipped[:last_space].rstrip(" ,;:-")
    return clipped


def detect_voice_prompt_injection(transcript: str) -> str | None:
    """Return rule label if spoken transcript attempts prompt/policy injection."""
    if not transcript:
        return None
    normalized = " ".join(_ZERO_WIDTH_RE.sub("", transcript).split())
    folded = fold_vietnamese_ascii(normalized)
    for label, pattern in VOICE_INJECTION_PATTERNS:
        if pattern.search(normalized) or pattern.search(folded):
            return label
    return None


def is_ambient_noise_prompt(transcript: str) -> bool:
    """Return True when an STT prompt is purely road noise, mic static, or a stray non-lexical filler.

    Never filters transcripts containing digits/currency symbols or actionable commands (yes/no/hi/ok/save).
    """
    if not transcript or not transcript.strip():
        return True
    if any(ch.isdigit() or ch in "$€₫" for ch in transcript):
        return False

    stripped = _STT_NOISE_TAG_RE.sub(" ", transcript)
    folded = fold_vietnamese_ascii(stripped).strip(" .!?,;:-–—…\"'()[]")
    if not folded:
        return True

    words = _NOISE_WORD_RE.findall(folded)
    if not words:
        return True
    if len(words) == 1 and len(words[0]) == 1:
        return True
    return len(words) <= 2 and all(w in _AMBIENT_FILLER_TOKENS for w in words)


def is_short_noise_interrupt(
    message: Mapping[str, Any],
    *,
    min_duration_ms: int = DEFAULT_NOISE_INTERRUPT_MIN_MS,
) -> bool:
    """Return True when a ConversationRelay interrupt looks like a sub-250ms cab-echo or road spike.

    Requires an explicit numeric durationUntilInterruptMs below min_duration_ms paired with an empty
    or single-word utteranceUntilInterrupt so genuine human barge-in always cancels immediately.
    """
    if "durationUntilInterruptMs" not in message:
        return False
    raw_dur = message.get("durationUntilInterruptMs")
    if isinstance(raw_dur, bool):
        return False
    try:
        dur_ms = int(raw_dur)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False
    if dur_ms < 0 or dur_ms >= max(1, int(min_duration_ms)):
        return False
    partial = str(message.get("utteranceUntilInterrupt", "")).strip()
    return len(partial.split()) <= 1
