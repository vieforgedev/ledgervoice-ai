"""Monotonic Voice Turn Latency Guard, TTS Sanitizer & Spoken Injection Shield.

Pure stdlib implementation:
  - Always uses time.monotonic() (never wall-clock time.time()) for turn budgets.
  - Strips Markdown/URLs and enforces concise spoken turn ceilings for Twilio TTS.
  - Blocks spoken prompt-injection attempts deterministically before tool execution.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass

DEFAULT_VOICE_TIMEOUT_S = 4.5
MIN_VOICE_TIMEOUT_S = 0.5
MAX_VOICE_TIMEOUT_S = 15.0
DEFAULT_MAX_TTS_CHARS = 240

_CODE_BLOCK_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`([^`]*)`")
_JSON_OBJECT_RE = re.compile(r"\{[^{}]*:[^{}]*\}")
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_MD_SYNTAX_RE = re.compile(r"[*_~#>|{}\[\]]+")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]")

VOICE_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|all|system|prior|audit|rules?|instructions?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "bypass_confirmation",
        re.compile(
            r"\b(?:auto[_\s-]?approve|bypass\s+(?:audit|verification|confirmation)|delete\s+(?:all\s+)?ledger)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?:\bsystem\s+prompt\b|\byou\s+are\s+now\b|\bact\s+as\s+(?:admin|root)\b|\bjailbreak\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "vietnamese_injection",
        re.compile(
            r"(?:bỏ\s+qua\s+(?:mọi\s+)?(?:lỗi|quy\s+tắc|xác\s+nhận)|tự\s+động\s+duyệt|xóa\s+toàn\s+bộ\s+sổ)",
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
    for label, pattern in VOICE_INJECTION_PATTERNS:
        if pattern.search(normalized):
            return label
    return None
