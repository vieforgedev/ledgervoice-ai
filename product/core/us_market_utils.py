"""U.S. SMB Market & Bilingual Hardening Utilities (100% Pure Python Stdlib).

Covers real-world U.S. market bottlenecks discovered during saturated field audit:
  - M21: Canonical vendor entity resolution (merges "Mike's Plumbing LLC", "The Mike Plumbing Co. #12")
  - M06: PCI-DSS credit card (Luhn), U.S. SSN, and bank routing/account PII redaction before LLM/DB/WS
  - M01: Payment rail classification (1099-NEC eligible Zelle/Check/ACH/Cash vs 1099-K Card/Venmo/PayPal)
  - M02: Corporate entity (S-Corp/C-Corp) & Attorney/Medical mandatory 1099-MISC exceptions
  - M04: State $600 1099 conformity warning set
  - M07: 2026 IRS Standard Mileage Rate exact integer-cent calculator (72.5c H1 / 76.0c H2)
  - M10: Bilingual spoken money ITN ("three fifty", "a grand", "ba trăm rưỡi") & 8kHz confusable digits
  - M17: U.S. local timezone tax-year resolver (ET/CT/MT/PT vs UTC Dec 31 rollover)
  - M24: Character-spaced TTS formatting for 8-char SHA-256 audit codes
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

# ---------------------------------------------------------------------------
# M01: Payment Rails — 1099-NEC Eligible vs 1099-K Processor Exempt
# ---------------------------------------------------------------------------
PAYMENT_METHODS_1099_NEC = frozenset({"unspecified", "zelle", "check", "ach", "wire", "cash"})
PAYMENT_METHODS_1099_K_EXEMPT = frozenset({"credit_card", "debit_card", "venmo", "paypal", "cash_app"})
ALL_PAYMENT_METHODS = PAYMENT_METHODS_1099_NEC | PAYMENT_METHODS_1099_K_EXEMPT

# M04: Notable U.S. states retaining a $600 state-level 1099 reporting floor
STATE_600_CONFORMITY_CODES = frozenset({"CA", "IL", "MA", "MD", "NJ", "OR", "PA", "VA", "VT", "WI"})

# M07: 2026 IRS Standard Business Mileage Rates in tenths-of-a-cent per mile (exact integer math)
# H1 (Jan-Jun): 72.5 cents/mile = 725 tenths-of-cent; H2 (Jul-Dec): 76.0 cents/mile = 760 tenths-of-cent
IRS_2026_MILEAGE_H1_TENTHS_CENT = 725
IRS_2026_MILEAGE_H2_TENTHS_CENT = 760

# M17: Fixed-offset fallback for Windows hosts without tzdata package
_US_TZ_FALLBACK_HOURS: dict[str, int] = {
    "America/New_York": -5,
    "America/Chicago": -6,
    "America/Denver": -7,
    "America/Los_Angeles": -8,
    "America/Phoenix": -7,
    "UTC": 0,
}

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad\u061c]")
_LEGAL_SUFFIX_RE = re.compile(
    r"\b(?:l\.?l\.?c\.?|inc\.?|incorporated|corp\.?|corporation|co\.?|company|ltd\.?|limited|p\.?l\.?l\.?c\.?|l\.?l\.?p\.?|l\.?p\.?)\b\.?",
    re.IGNORECASE,
)
_STORE_NUM_RE = re.compile(r"(?:#\s*\d+|\bstore\s*#?\s*\d+\b)", re.IGNORECASE)
_POSSESSIVE_RE = re.compile(r"['’]s\b", re.IGNORECASE)
_LEADING_THE_RE = re.compile(r"^the\s+", re.IGNORECASE)
_NON_ALNUM_SPACE_RE = re.compile(r"[^a-z0-9\u00c0-\u024f\u1e00-\u1eff\s]+")

# M06: PCI-DSS & PII redaction regexes
_SSN_HYPHEN_RE = re.compile(r"\b\d{3}[-.]\d{2}[-.]\d{4}\b")
_SSN_LABELED_RE = re.compile(
    r"\b(?:ssn|social\s+security(?:\s+number)?|số\s+an\s+sinh|so\s+an\s+sinh)\s*(?:is|number|#|:)?\s*(\d{3}[\s.-]?\d{2}[\s.-]?\d{4})\b",
    re.IGNORECASE,
)
_EIN_LABELED_RE = re.compile(
    r"\b(?:ein|fein|tax\s*id(?:\s+number)?|mã\s+số\s+thuế)\s*(?:is|number|#|:)?\s*(\d{2}[-\s]?\d{7})\b",
    re.IGNORECASE,
)
_CVV_LABELED_RE = re.compile(
    r"\b(?:cvv|cvc|cid|security\s+code|mã\s+bảo\s+mật\s+thẻ)\s*(?:is|number|#|:)?\s*(\d{3,4})\b",
    re.IGNORECASE,
)
_BANK_NUM_RE = re.compile(
    r"\b(?:routing|account|acct|số\s+tài\s+khoản|so\s+tai\s+khoan|cuenta)\s*(?:number|num|no\.?|#|:)?\s*(\d{7,17})\b",
    re.IGNORECASE,
)
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)\d(?:[\s-]?\d){12,18}(?!\d)")

# M01: Payment rail matchers (accent-folded)
_PAYMENT_RAIL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("zelle", re.compile(r"\bzelle\b", re.IGNORECASE)),
    ("venmo", re.compile(r"\bvenmo\b", re.IGNORECASE)),
    ("paypal", re.compile(r"\bpaypal\b", re.IGNORECASE)),
    ("cash_app", re.compile(r"\bcash\s*app\b", re.IGNORECASE)),
    (
        "credit_card",
        re.compile(
            r"\b(?:credit\s+card|company\s+card|business\s+card|visa|mastercard|amex|american\s+express|discover|card\s+ending|the\s+tin\s+dung|tarjeta\s+de\s+credito)\b",
            re.IGNORECASE,
        ),
    ),
    ("debit_card", re.compile(r"\b(?:debit\s+card|the\s+ghi\s+no|tarjeta\s+de\s+debito)\b", re.IGNORECASE)),
    ("ach", re.compile(r"\b(?:ach|direct\s+deposit|bank\s+transfer)\b", re.IGNORECASE)),
    ("wire", re.compile(r"\b(?:wire\s+transfer|wired|chuyen\s+khoan)\b", re.IGNORECASE)),
    ("check", re.compile(r"\b(?:by\s+check|paper\s+check|wrote\s+a\s+check|check\s*#?\s*\d*|cheque|bang\s+sec|viet\s+sec)\b", re.IGNORECASE)),
    ("cash", re.compile(r"\b(?:in\s+cash|paid\s+cash|by\s+cash|cash\s+payment|tien\s+mat|efectivo)\b", re.IGNORECASE)),
)

# M02: Corporate / Attorney / Medical signals
_CORP_RE = re.compile(r"\b(?:inc\.?|corp\.?|corporation|s-?corp|c-?corp)\b", re.IGNORECASE)
_ATTORNEY_RE = re.compile(r"\b(?:attorney|law\s+firm|law\s+office|legal\s+services?|lawyer|esquire|esq\.?|luat\s+su|abogado)\b", re.IGNORECASE)
_MEDICAL_RE = re.compile(r"\b(?:medical|healthcare|clinic|hospital|dental|doctor|physician|phong\s+kham|y\s+te)\b", re.IGNORECASE)

# M07: Mileage spoken detector
_MILEAGE_RE = re.compile(
    r"\b(?:drove|drive|driving|mileage|logged|chay|di|maneje|recorri)\s+(\d{1,4}(?:\.\d)?)\s*(?:miles?|mi\b|dam|millas?)\b"
    r"|\b(\d{1,4}(?:\.\d)?)\s*(?:miles?|dam|millas?)\s+(?:for|to|driving|di|cho|para)\b",
    re.IGNORECASE,
)

# M10: Spoken money idioms (English + Vietnamese-American)
_TIME_SHORTHAND_RE = re.compile(
    r"\b(?:at\s+)?(?:one|two|three|four|five|six|seven|eight|nine)\s+fifty\s*(?:am|pm|a\.m\.|p\.m\.)\b",
    re.IGNORECASE,
)
_SMALL_TICKET_CONTEXT_RE = re.compile(
    r"\b(?:coffee|starbucks|latte|espresso|donut|bagel|parking|toll|soda|water|snack|burger|taco|tea|sandwich|breakfast|milk|bread|cup|ice|tip)\b",
    re.IGNORECASE,
)
_SHORTHAND_FIFTY_RE = re.compile(
    r"\b(one|a|two|three|four|five|six|seven|eight|nine)\s+fifty(?:\s*(bucks|dollars))?\b",
    re.IGNORECASE,
)
_SHORTHAND_FIFTY_MAP: dict[str, int] = {
    "a": 1, "one": 1, "two": 2, "three": 3, "four": 4,
    "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
}

_SPOKEN_MONEY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bhalf\s+a\s+grand\b", re.IGNORECASE), "$500"),
    (re.compile(r"\ba\s+grand\s+and\s+a\s+half\b", re.IGNORECASE), "$1500"),
    (re.compile(r"\btwo\s+grand\s+and\s+a\s+half\b", re.IGNORECASE), "$2500"),
    (re.compile(r"\bone\s+grand\b|\ba\s+grand\b", re.IGNORECASE), "$1000"),
    (re.compile(r"\btwo\s+grand\b", re.IGNORECASE), "$2000"),
    (re.compile(r"\bthree\s+grand\b", re.IGNORECASE), "$3000"),
    (re.compile(r"\bbucks\b", re.IGNORECASE), "dollars"),
    # Vietnamese-American spoken idioms (accented & unaccented)
    (re.compile(r"\b(?:một|mot)\s+(?:ngàn|ngan|nghìn|nghin)\s+(?:rưỡi|ruoi)\s*(?:đô|do|usd)?\b", re.IGNORECASE), "$1500"),
    (re.compile(r"\b(?:hai)\s+(?:ngàn|ngan|nghìn|nghin)\s+(?:rưỡi|ruoi)\s*(?:đô|do|usd)?\b", re.IGNORECASE), "$2500"),
    (re.compile(r"\b(?:một|mot)\s+(?:trăm|tram)\s+(?:rưỡi|ruoi)\s*(?:đô|do|usd)?\b", re.IGNORECASE), "$150"),
    (re.compile(r"\b(?:hai)\s+(?:trăm|tram)\s+(?:rưỡi|ruoi)\s*(?:đô|do|usd)?\b", re.IGNORECASE), "$250"),
    (re.compile(r"\b(?:ba)\s+(?:trăm|tram)\s+(?:rưỡi|ruoi)\s*(?:đô|do|usd)?\b", re.IGNORECASE), "$350"),
    (re.compile(r"\b(?:bốn|bon|tư|tu)\s+(?:trăm|tram)\s+(?:rưỡi|ruoi)\s*(?:đô|do|usd)?\b", re.IGNORECASE), "$450"),
    (re.compile(r"\b(?:năm|nam)\s+(?:trăm|tram)\s+(?:rưỡi|ruoi)\s*(?:đô|do|usd)?\b", re.IGNORECASE), "$550"),
)

# 8kHz telephony confusable teen/ty dollar integers ($13..$19 vs $30..$90)
_CONFUSABLE_8KHZ_DOLLARS = frozenset({13, 14, 15, 16, 17, 18, 19, 30, 40, 50, 60, 70, 80, 90})


def _fold_ascii(text: str) -> str:
    if not text:
        return ""
    replaced = text.replace("đ", "d").replace("Đ", "D")
    decomposed = unicodedata.normalize("NFKD", replaced)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(stripped.lower().split())


def canonical_merchant_key(raw: str) -> str:
    """Resolve vendor name variants into one canonical 1099-NEC key (M21).

    Examples:
      "Mike's Plumbing LLC"      -> "mike plumbing"
      "The Mike Plumbing Co #12" -> "mike plumbing"
      "Mike Plumbing"            -> "mike plumbing"
    """
    nfkc = unicodedata.normalize("NFKC", raw).replace("\u00a0", " ")
    cleaned = _ZERO_WIDTH_RE.sub("", nfkc).strip()
    cleaned = _STORE_NUM_RE.sub(" ", cleaned)
    cleaned = _POSSESSIVE_RE.sub("", cleaned)
    cleaned = _LEGAL_SUFFIX_RE.sub(" ", cleaned)
    cleaned = _NON_ALNUM_SPACE_RE.sub(" ", cleaned.lower())
    cleaned = " ".join(cleaned.split())
    cleaned = _LEADING_THE_RE.sub("", cleaned).strip()
    return cleaned or " ".join(nfkc.lower().split())


def _passes_luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def redact_sensitive_pii(text: str) -> tuple[str, tuple[str, ...]]:
    """Scrub PCI credit cards (Luhn), U.S. SSNs, CVV, EIN, and bank numbers before LLM/DB/WS (M06)."""
    if not text:
        return "", ()

    labels: list[str] = []
    # Normalize NFKC first so Fullwidth digits (e.g., ４１１１ or １０４－１４－１０６８) cannot evade redaction
    redacted = unicodedata.normalize("NFKC", text)

    # 1. Luhn-valid payment card numbers (13-19 digits)
    def _replace_card(match: re.Match[str]) -> str:
        raw_chunk = match.group(0)
        digits = "".join(ch for ch in raw_chunk if ch.isdigit())
        if _passes_luhn(digits):
            if "PCI_CARD" not in labels:
                labels.append("PCI_CARD")
            return "[REDACTED-CARD]"
        return raw_chunk

    redacted = _CARD_CANDIDATE_RE.sub(_replace_card, redacted)

    # 2. U.S. SSN (hyphenated or labeled)
    if _SSN_HYPHEN_RE.search(redacted):
        redacted = _SSN_HYPHEN_RE.sub("[REDACTED-SSN]", redacted)
        if "SSN" not in labels:
            labels.append("SSN")

    def _replace_labeled_ssn(match: re.Match[str]) -> str:
        if "SSN" not in labels:
            labels.append("SSN")
        prefix = match.group(0)[: match.start(1) - match.start(0)]
        return f"{prefix}[REDACTED-SSN]"

    redacted = _SSN_LABELED_RE.sub(_replace_labeled_ssn, redacted)

    # 3. Labeled EIN / Tax ID & CVV / Security code
    def _replace_ein(match: re.Match[str]) -> str:
        if "TAX_ID" not in labels:
            labels.append("TAX_ID")
        prefix = match.group(0)[: match.start(1) - match.start(0)]
        return f"{prefix}[REDACTED-TAXID]"

    redacted = _EIN_LABELED_RE.sub(_replace_ein, redacted)

    def _replace_cvv(match: re.Match[str]) -> str:
        if "PCI_CVV" not in labels:
            labels.append("PCI_CVV")
        prefix = match.group(0)[: match.start(1) - match.start(0)]
        return f"{prefix}[REDACTED-CVV]"

    redacted = _CVV_LABELED_RE.sub(_replace_cvv, redacted)

    # 4. Context-labeled bank routing/account numbers (7-17 digits)
    def _replace_bank_num(match: re.Match[str]) -> str:
        if "BANK_ACCOUNT_NUMBER" not in labels:
            labels.append("BANK_ACCOUNT_NUMBER")
        prefix = match.group(0)[: match.start(1) - match.start(0)]
        return f"{prefix}[REDACTED-BANK]"

    redacted = _BANK_NUM_RE.sub(_replace_bank_num, redacted)

    return redacted, tuple(labels)


def detect_payment_method(text: str) -> str:
    """Detect U.S. payment rail from spoken transcript (M01)."""
    if not text or not text.strip():
        return "unspecified"
    folded = _fold_ascii(text)
    for method, pattern in _PAYMENT_RAIL_PATTERNS:
        if pattern.search(folded):
            return method
    return "unspecified"


EXEMPT_RETAIL_C_CORP_VENDORS = frozenset(
    {
        "home depot",
        "the home depot",
        "lowes",
        "lowe's",
        "ace hardware",
        "harbor freight",
        "menards",
        "costco",
        "walmart",
        "target",
        "amazon",
        "sam's club",
        "sams club",
        "shell",
        "chevron",
        "exxon",
        "mobil",
        "bp",
        "sunoco",
        "valero",
        "pilot",
        "pilot flying j",
        "loves",
        "love's",
        "autozone",
        "oreilly",
        "o'reilly",
        "napa",
        "staples",
        "office depot",
        "best buy",
        "starbucks",
        "mcdonalds",
        "mcdonald's",
        "usps",
        "ups",
        "fedex",
    }
)


def is_1099_nec_exempt_retail_vendor(merchant: str) -> bool:
    """Return True if merchant is a well-known U.S. retail/fuel C-Corp goods vendor (exempt from 1099-NEC)."""
    key = canonical_merchant_key(merchant or "")
    if not key:
        return False
    if key in EXEMPT_RETAIL_C_CORP_VENDORS:
        return True
    return any(key.startswith(f"{v} ") or key == v for v in EXEMPT_RETAIL_C_CORP_VENDORS)


def is_1099_nec_eligible_rail(payment_method: str) -> bool:
    """Return True if payment rail is reportable on Form 1099-NEC (False for 1099-K card/TPSO)."""
    norm = (payment_method or "unspecified").strip().lower()
    return norm not in PAYMENT_METHODS_1099_K_EXEMPT


def detect_entity_and_special_1099(text: str, merchant: str = "") -> tuple[str, bool, bool]:
    """Detect (entity_type, is_attorney, is_medical) for corporate 1099 exceptions (M02)."""
    combined = _fold_ascii(f"{merchant} {text}")
    is_attorney = _ATTORNEY_RE.search(combined) is not None
    is_medical = _MEDICAL_RE.search(combined) is not None
    if re.search(r"\bs-?corp\b", combined):
        entity_type = "s_corp"
    elif re.search(r"\bc-?corp\b", combined):
        entity_type = "c_corp"
    elif _CORP_RE.search(combined):
        entity_type = "corp"
    elif is_1099_nec_exempt_retail_vendor(merchant):
        entity_type = "c_corp"
    elif re.search(r"\bl\.?l\.?c\.?\b", combined):
        entity_type = "llc"
    else:
        entity_type = "unknown"
    return entity_type, is_attorney, is_medical


_K_MULTIPLIER_RE = re.compile(r"\b(\d{1,5}(?:\.\d{1,2})?)\s*k\b", re.IGNORECASE)
_VI_TRIEU_RUOI_RE = re.compile(r"\b(\d{1,4})\s*(?:triệu|trieu)\s*(?:rưỡi|ruoi)\b", re.IGNORECASE)
_VI_TRIEU_RE = re.compile(r"\b(\d{1,4}(?:\.\d{1,2})?)\s*(?:triệu|trieu)\b", re.IGNORECASE)
_VI_NGHIN_RE = re.compile(r"\b(\d{1,5}(?:\.\d{1,2})?)\s*(?:nghìn|nghin|ngàn|ngan)\b", re.IGNORECASE)

_EN_UNITS: dict[str, int] = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
    "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
}
_EN_TENS: dict[str, int] = {
    "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
    "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90,
}
_EN_WORD_NUM_RE = re.compile(
    r"\b((?:(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|"
    r"twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand)(?:[\s-]+(?:and[\s-]+)?){0,1})+)\b(?=\s+(?:dollars?|bucks?|cents?)\b)",
    re.IGNORECASE,
)
_EXTRA_BILINGUAL_WORDS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bcuatro\s+cincuenta\b", re.IGNORECASE), "450"),
    (re.compile(r"\btres\s+cincuenta\b", re.IGNORECASE), "350"),
    (re.compile(r"\bdos\s+cincuenta\b", re.IGNORECASE), "250"),
    (re.compile(r"\bmil\s+quinientos\b", re.IGNORECASE), "1500"),
    (re.compile(r"\bdos\s+mil\b", re.IGNORECASE), "2000"),
    (re.compile(r"\bdoscientos\b", re.IGNORECASE), "200"),
    (re.compile(r"\b(?:một|mot)\s+(?:trăm|tram)\b", re.IGNORECASE), "100"),
    (re.compile(r"\b(?:hai)\s+(?:trăm|tram)\b", re.IGNORECASE), "200"),
    (re.compile(r"\b(?:ba)\s+(?:trăm|tram)\b", re.IGNORECASE), "300"),
    (re.compile(r"\b(?:bốn|bon)\s+(?:trăm|tram)\b", re.IGNORECASE), "400"),
    (re.compile(r"\b(?:năm|nam)\s+(?:trăm|tram)\b", re.IGNORECASE), "500"),
)


def _words_to_int_en(phrase: str) -> int | None:
    tokens = [t for t in re.split(r"[\s-]+", phrase.strip().lower()) if t and t != "and"]
    if not tokens:
        return None
    total = 0
    current = 0
    matched_any = False
    for tok in tokens:
        if tok in _EN_UNITS:
            current += _EN_UNITS[tok]
            matched_any = True
        elif tok in _EN_TENS:
            current += _EN_TENS[tok]
            matched_any = True
        elif tok == "hundred":
            current = (current or 1) * 100
            matched_any = True
        elif tok == "thousand":
            total += (current or 1) * 1000
            current = 0
            matched_any = True
        else:
            return None
    val = total + current
    return val if matched_any and val > 0 else None


def _scale_decimal_str(raw: str, factor: int) -> str:
    if "." in raw:
        w, f = raw.split(".", 1)
        scale = 10 ** len(f)
        val = (int(w or "0") * scale + int(f or "0")) * factor // scale
        return str(val)
    return str(int(raw) * factor)


def normalize_spoken_money_idioms(text: str) -> str:
    """Convert U.S. & bilingual spoken money slang/word-numbers & NFKC digits to canonical form (M10/U16)."""
    if not text:
        return ""
    out = unicodedata.normalize("NFKC", text)
    # Disambiguate US "four fifty" ($4.50 coffee/parking vs $450 contractor vs 4:50 PM time)
    is_small_ticket = _SMALL_TICKET_CONTEXT_RE.search(out) is not None

    def _repl_shorthand_fifty(m: re.Match[str]) -> str:
        tail = out[m.end() : m.end() + 8].lstrip().lower()
        if tail.startswith(("am", "pm", "a.m", "p.m")):
            return m.group(0)
        head = _SHORTHAND_FIFTY_MAP.get(m.group(1).lower(), 0)
        if head <= 0:
            return m.group(0)
        has_dollar_unit = bool(m.group(2))
        if is_small_ticket and not has_dollar_unit:
            return f"${head}.50"
        return f"${head * 100 + 50}"

    out = _SHORTHAND_FIFTY_RE.sub(_repl_shorthand_fifty, out)
    for pattern, repl in _SPOKEN_MONEY_PATTERNS:
        out = pattern.sub(repl, out)
    out = _VI_TRIEU_RUOI_RE.sub(lambda m: str(int(m.group(1)) * 1_000_000 + 500_000), out)
    out = _VI_TRIEU_RE.sub(lambda m: _scale_decimal_str(m.group(1), 1_000_000), out)
    out = _VI_NGHIN_RE.sub(lambda m: _scale_decimal_str(m.group(1), 1_000), out)
    out = _K_MULTIPLIER_RE.sub(lambda m: _scale_decimal_str(m.group(1), 1_000), out)
    for pattern, repl in _EXTRA_BILINGUAL_WORDS:
        out = pattern.sub(repl, out)

    def _repl_en_words(m: re.Match[str]) -> str:
        val = _words_to_int_en(m.group(1))
        return str(val) if val is not None else m.group(0)

    out = _EN_WORD_NUM_RE.sub(_repl_en_words, out)
    return out


def has_8khz_confusable_amount(amount_minor: int, currency: str) -> bool:
    """Return True when whole USD amount falls into 8kHz telephony teen/ty confusable set (M10)."""
    if currency.upper() != "USD" or amount_minor <= 0:
        return False
    whole, cents = divmod(amount_minor, 100)
    return cents == 0 and whole in _CONFUSABLE_8KHZ_DOLLARS


def parse_mileage_deduction(text: str, *, as_of_month: int = 12) -> tuple[float, int, int] | None:
    """Parse spoken business mileage and return (miles, rate_tenths_cent, deduction_minor) (M07).

    Uses exact integer math:
      - H1 2026 (months 1..6): 72.5 cents/mile (725 tenths-of-cent)
      - H2 2026 (months 7..12): 76.0 cents/mile (760 tenths-of-cent)
    """
    if not text or not text.strip():
        return None
    folded = _fold_ascii(text)
    match = _MILEAGE_RE.search(folded)
    if match is None:
        return None
    raw_miles = match.group(1) or match.group(2)
    if not raw_miles:
        return None
    # Integer tenths-of-mile to avoid float drift
    if "." in raw_miles:
        whole_s, frac_s = raw_miles.split(".", 1)
        miles_tenths = int(whole_s) * 10 + int(frac_s[:1] or "0")
    else:
        miles_tenths = int(raw_miles) * 10
    if miles_tenths <= 0 or miles_tenths > 50_000:
        return None
    rate_tenths = IRS_2026_MILEAGE_H1_TENTHS_CENT if 1 <= as_of_month <= 6 else IRS_2026_MILEAGE_H2_TENTHS_CENT
    # (miles_tenths / 10) * (rate_tenths / 10) cents = (miles_tenths * rate_tenths) / 100 cents (round half up)
    deduction_minor = (miles_tenths * rate_tenths + 50) // 100
    return (miles_tenths / 10.0, rate_tenths, deduction_minor)


def us_local_tax_year(
    tz_name: str = "America/New_York",
    now_utc: datetime | None = None,
) -> tuple[int, str]:
    """Return (local_tax_year, local_iso_date) in a U.S. timezone to prevent UTC Dec-31 drift (M17)."""
    utc_dt = now_utc or datetime.now(timezone.utc)
    if utc_dt.tzinfo is None:
        utc_dt = utc_dt.replace(tzinfo=timezone.utc)
    clean_tz = tz_name.strip() or "America/New_York"
    try:
        tz = ZoneInfo(clean_tz)
    except ZoneInfoNotFoundError:
        offset_h = _US_TZ_FALLBACK_HOURS.get(clean_tz, -5)
        tz = timezone(timedelta(hours=offset_h))  # type: ignore[assignment]
    local_dt = utc_dt.astimezone(tz)
    return local_dt.year, local_dt.date().isoformat()


def format_code_for_tts(short_hash: str) -> str:
    """Format an 8-char SHA-256 hex prefix with spaces so TTS spells each character clearly (M24)."""
    clean = "".join(ch for ch in short_hash.strip().upper() if ch.isalnum())
    return " ".join(clean)
