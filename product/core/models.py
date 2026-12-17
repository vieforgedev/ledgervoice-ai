"""Immutable integer-money domain models for LedgerVoice AI (Pure Stdlib).

All monetary values are represented strictly in integer minor units
(e.g., USD cents or VND dong) to eliminate floating-point drift.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass
from typing import Any

from product.core.us_market_utils import (
    ALL_PAYMENT_METHODS,
    canonical_merchant_key,
)

SUPPORTED_CURRENCIES = frozenset({"USD", "VND", "EUR", "GBP", "SGD", "JPY"})
ZERO_DECIMAL_CURRENCIES = frozenset({"VND", "JPY"})
VALID_ENTRY_TYPES = frozenset({"SALE", "EXPENSE", "CREDIT_MEMO"})

# Explicit bounded ceilings well below signed 64-bit SQLite INTEGER max (9.22e18)
MAX_MINOR_AMOUNT = 10**15
MAX_LINE_QUANTITY = 10**9
MAX_ITEMS_PER_ENTRY = 200
MAX_TAX_RATE_BPS = 100_000  # 1000.00% hard ceiling

_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad\u061c]")
_HOMOGLYPH_TRANSLATION = str.maketrans(
    {
        # Cyrillic confusables
        "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H",
        "\u0406": "I", "\u0408": "J", "\u041a": "K", "\u041c": "M", "\u041e": "O",
        "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X", "\u0423": "Y",
        "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u0458": "j",
        "\u043e": "o", "\u0440": "p", "\u0455": "s", "\u0445": "x", "\u0443": "y",
        # Greek confusables
        "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
        "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
        "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
        "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v",
    }
)

# 100% synthetic demo fixtures (strictly fictional — zero real customer data)
SYNTHETIC_DEMO_MERCHANTS: tuple[dict[str, str], ...] = (
    {
        "merchant": "Harbor Bean Coffee Roasters",
        "demo_phone": "+15550100101",
        "currency": "USD",
    },
    {
        "merchant": "Sunrise Neighborhood Grocer",
        "demo_phone": "+15550100102",
        "currency": "VND",
    },
)


def normalize_identifier_text(raw: str) -> str:
    """NFKC-normalize, strip zero-width chars, and fold Cyrillic homoglyphs."""
    nfkc = unicodedata.normalize("NFKC", raw).replace("\u00a0", " ")
    stripped = _INVISIBLE_CHARS_RE.sub("", nfkc)
    return stripped.translate(_HOMOGLYPH_TRANSLATION)


def has_homoglyph_or_invisible_spoofing(raw: str) -> bool:
    """Return True if text mixes Latin with confusable Cyrillic lookalikes or ZWSP."""
    if not raw:
        return False
    if _INVISIBLE_CHARS_RE.search(raw):
        return True
    has_latin = any("A" <= ch <= "Z" or "a" <= ch <= "z" for ch in raw)
    has_confusable = any(ord(ch) in _HOMOGLYPH_TRANSLATION for ch in raw)
    return has_latin and has_confusable


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    if "\x00" in value:
        raise ValueError(f"{field_name} must not contain NUL bytes")
    return value.strip()


def _require_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer minor unit, got {type(value).__name__}")
    return value


def compute_tax_minor(subtotal_minor: int, tax_rate_bps: int) -> int:
    """Round-half-up integer basis-point tax computation (zero float drift)."""
    subtotal = _require_int(subtotal_minor, "subtotal_minor")
    bps = _require_int(tax_rate_bps, "tax_rate_bps")
    if subtotal <= 0 or bps <= 0:
        return 0
    return (subtotal * bps + 5000) // 10000


def format_money_for_speech(amount_minor: int, currency: str) -> str:
    """Format integer minor units into concise, TTS-friendly spoken money text."""
    amt = _require_int(amount_minor, "amount_minor")
    if amt < 0:
        raise ValueError("amount_minor cannot be negative")
    cur = _require_non_empty_str(currency, "currency").upper()
    if cur not in SUPPORTED_CURRENCIES:
        raise ValueError(f"Unsupported currency: {cur}")
    if cur in ZERO_DECIMAL_CURRENCIES:
        unit = "dong" if cur == "VND" else "yen"
        return f"{amt:,} {unit}"
    whole, cents = divmod(amt, 100)
    if cur == "USD":
        if cents == 0:
            return f"{whole:,} dollars"
        return f"{whole:,} dollars and {cents} cents"
    if cents == 0:
        return f"{whole:,} {cur}"
    return f"{whole:,}.{cents:02d} {cur}"


@dataclass(frozen=True, slots=True)
class VoiceLineItem:
    """Immutable voice-captured line item with exact integer money math."""

    description: str
    quantity: int
    unit_price_minor: int
    claimed_line_total_minor: int

    def __post_init__(self) -> None:
        _require_non_empty_str(self.description, "description")
        qty = _require_int(self.quantity, "quantity")
        unit = _require_int(self.unit_price_minor, "unit_price_minor")
        claimed = _require_int(self.claimed_line_total_minor, "claimed_line_total_minor")
        if qty <= 0 or qty > MAX_LINE_QUANTITY:
            raise ValueError(f"quantity must be between 1 and {MAX_LINE_QUANTITY}")
        if unit < 0 or unit > MAX_MINOR_AMOUNT:
            raise ValueError(f"unit_price_minor must be between 0 and {MAX_MINOR_AMOUNT}")
        if claimed < 0 or claimed > MAX_MINOR_AMOUNT:
            raise ValueError(f"claimed_line_total_minor must be between 0 and {MAX_MINOR_AMOUNT}")
        if qty * unit > MAX_MINOR_AMOUNT:
            raise ValueError(f"quantity * unit_price_minor exceeds ceiling {MAX_MINOR_AMOUNT}")

    @property
    def expected_line_total_minor(self) -> int:
        return self.quantity * self.unit_price_minor

    @property
    def has_line_math_mismatch(self) -> bool:
        return self.claimed_line_total_minor != self.expected_line_total_minor

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class VoiceLedgerEntry:
    """Immutable voice bookkeeping entry verified strictly in integer minor units."""

    call_sid: str
    turn_id: str
    merchant: str
    entry_type: str
    currency: str
    items: tuple[VoiceLineItem, ...]
    claimed_total_minor: int
    tax_rate_bps: int = 0
    notes: str = ""
    payment_method: str = "unspecified"
    business_purpose: str = ""
    tip_minor: int = 0
    retainage_minor: int = 0
    reversal_of_id: int | None = None
    caller_phone: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str(self.call_sid, "call_sid")
        _require_non_empty_str(self.turn_id, "turn_id")
        _require_non_empty_str(self.merchant, "merchant")
        etype = _require_non_empty_str(self.entry_type, "entry_type").upper()
        if etype not in VALID_ENTRY_TYPES:
            raise ValueError(f"Invalid entry_type: {etype}")
        cur = _require_non_empty_str(self.currency, "currency").upper()
        if cur not in SUPPORTED_CURRENCIES:
            raise ValueError(f"Unsupported currency: {cur}")
        if not self.items:
            raise ValueError("VoiceLedgerEntry must contain at least one item")
        if len(self.items) > MAX_ITEMS_PER_ENTRY:
            raise ValueError(f"VoiceLedgerEntry exceeds max {MAX_ITEMS_PER_ENTRY} items")
        claimed = _require_int(self.claimed_total_minor, "claimed_total_minor")
        if claimed < 0 or claimed > MAX_MINOR_AMOUNT:
            raise ValueError(f"claimed_total_minor must be between 0 and {MAX_MINOR_AMOUNT}")
        bps = _require_int(self.tax_rate_bps, "tax_rate_bps")
        if bps < 0 or bps > MAX_TAX_RATE_BPS:
            raise ValueError(f"tax_rate_bps must be between 0 and {MAX_TAX_RATE_BPS}")
        if "\x00" in self.notes or "\x00" in self.business_purpose:
            raise ValueError("notes and business_purpose must not contain NUL bytes")
        pm = (self.payment_method or "unspecified").strip().lower()
        if pm not in ALL_PAYMENT_METHODS:
            raise ValueError(f"Unsupported payment_method: {self.payment_method}")
        tip = _require_int(self.tip_minor, "tip_minor")
        if tip < 0 or tip > MAX_MINOR_AMOUNT:
            raise ValueError(f"tip_minor must be between 0 and {MAX_MINOR_AMOUNT}")
        ret = _require_int(self.retainage_minor, "retainage_minor")
        if ret < 0 or ret > MAX_MINOR_AMOUNT:
            raise ValueError(f"retainage_minor must be between 0 and {MAX_MINOR_AMOUNT}")

    @property
    def normalized_merchant(self) -> str:
        return canonical_merchant_key(normalize_identifier_text(self.merchant))

    @property
    def computed_subtotal_minor(self) -> int:
        return sum(it.expected_line_total_minor for it in self.items)

    @property
    def computed_tax_minor(self) -> int:
        return compute_tax_minor(self.computed_subtotal_minor, self.tax_rate_bps)

    @property
    def computed_total_minor(self) -> int:
        return self.computed_subtotal_minor + self.computed_tax_minor

    @property
    def has_math_mismatch(self) -> bool:
        return (
            any(it.has_line_math_mismatch for it in self.items)
            or self.claimed_total_minor != self.computed_total_minor
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_sid": self.call_sid,
            "turn_id": self.turn_id,
            "merchant": self.merchant,
            "entry_type": self.entry_type.upper(),
            "currency": self.currency.upper(),
            "items": [it.to_dict() for it in self.items],
            "claimed_total_minor": self.claimed_total_minor,
            "computed_subtotal_minor": self.computed_subtotal_minor,
            "computed_tax_minor": self.computed_tax_minor,
            "computed_total_minor": self.computed_total_minor,
            "tax_rate_bps": self.tax_rate_bps,
            "notes": self.notes,
            "payment_method": (self.payment_method or "unspecified").strip().lower(),
            "business_purpose": self.business_purpose,
            "tip_minor": self.tip_minor,
            "retainage_minor": self.retainage_minor,
            "reversal_of_id": self.reversal_of_id,
            "caller_phone": self.caller_phone,
        }
