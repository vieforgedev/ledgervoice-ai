"""Zero-Trust U.S. 2026 Tax, BEC Fraud Auditor & Trilingual ATC Read-Back Engine.

Pure Python stdlib (zero external runtime dependencies, zero floating-point money math):
  - 2026 OBBBA IRS Form 1099-NEC $2,000 subcontractor threshold tracking (85% / 100% + W-9 alert)
  - IRS Schedule C expense categorization
  - Deterministic arithmetic verification, duplicate replay, price-spike (> +30%), BEC wire fraud
  - Aviation-style ATC Read-Back generator in en-US, es-US, and vi-VN (<= 240 chars TTS-safe)
  - Deterministic offline trilingual spoken parser for resilient demos & zero-key testing
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from statistics import median
from typing import Any

from product.core.models import (
    MAX_LINE_QUANTITY,
    MAX_MINOR_AMOUNT,
    VoiceLedgerEntry,
    VoiceLineItem,
    compute_tax_minor,
    format_money_for_speech,
    has_homoglyph_or_invisible_spoofing,
)
from product.core.us_market_utils import (
    STATE_600_CONFORMITY_CODES,
    detect_entity_and_special_1099,
    detect_payment_method,
    has_8khz_confusable_amount,
    is_1099_nec_eligible_rail,
    normalize_spoken_money_idioms,
    parse_mileage_deduction,
    redact_sensitive_pii,
)
from product.core.voice_policy import (
    DEFAULT_MAX_TTS_CHARS,
    detect_voice_prompt_injection,
    fold_vietnamese_ascii,
    sanitize_for_tts,
)

# OBBBA federal Form 1099-NEC reporting thresholds in integer USD cents
# (2026: $2,000.00; 2027+: inflation-adjusted & rounded to nearest $100 -> $2,100.00)
threshold_by_tax_year: dict[int, int] = {
    2026: 200_000,
    2027: 210_000,
}
IRS_1099_NEC_2026_THRESHOLD_MINOR = threshold_by_tax_year[2026]
IRS_1099_APPROACHING_PCT = 85
IRS_TAXABLE_INCOME_REMINDER = (
    "Note: All taxable income must still be reported to the IRS even when payments "
    "fall below the Form 1099-NEC reporting threshold."
)
PRICE_SPIKE_THRESHOLD_BPS = 3000  # +30.00% above historical vendor median
ESTIMATED_QUARTERLY_TAX_BPS = 2500  # 25.00% conservative safe-harbor reserve on 1099 sales


def get_1099_nec_threshold_minor(tax_year: int = 2026) -> int:
    """Return the federal Form 1099-NEC reporting threshold in integer USD cents."""
    if tax_year in threshold_by_tax_year:
        return threshold_by_tax_year[tax_year]
    if tax_year > max(threshold_by_tax_year):
        return threshold_by_tax_year[max(threshold_by_tax_year)]
    return IRS_1099_NEC_2026_THRESHOLD_MINOR

VALID_VERDICTS = frozenset({"AUTO_APPROVE", "FLAG_FOR_REVIEW", "REJECT_FRAUD"})
VALID_SEVERITIES = frozenset({"INFO", "WARNING", "CRITICAL"})
SUPPORTED_VOICE_LANGUAGES = frozenset({"en-US", "es-US", "vi-VN"})

_BEC_BANK_CHANGE_RE = re.compile(
    r"(?:new\s+bank\s+account|new\s+(?:routing|account|wire|ach)\s*(?:number|details?|instructions?)?"
    r"|chang(?:e|ed|ing)\s+(?:my|our|the|their|vendor)?\s*(?:bank(?:ing)?|routing|ach|wire)\s*(?:account|details?|info|number|instructions?)?"
    r"|bank\s+(?:account|details?|info)\s*(?:chang(?:e|ed)|updat(?:e|ed))"
    r"|updat(?:e|ed)\s+(?:my|our|the|vendor)?\s*(?:bank(?:ing)?|wire|ach|routing)\s*(?:account|details?|number|instructions?)?"
    r"|different\s+bank\s+account|switch(?:ed)?\s+(?:to\s+(?:a\s+)?)?(?:new\s+)?bank\s+account"
    r"|remit\s+to\s+(?:a\s+|this\s+)?new\s+(?:bank\s+)?account|wire\s+to\s+(?:a\s+|this\s+)?new\s+(?:bank\s+)?account"
    r"|pay\s+to\s+(?:a\s+|this\s+)?new\s+(?:bank\s+)?account|routing\s+number\s+changed"
    r"|urgent\s+wire\s+transfer|wire\s+transfer\s+immediately|offshore\s+(?:bank\s+)?account"
    r"|pay\s+via\s+crypto|gift\s+card\s+payment"
    r"|cuenta\s+bancaria\s+nueva|cambiar\s+(?:la\s+)?cuenta\s+bancaria|transferencia\s+urgente"
    r"|(?:thay\s+)?doi\s+(?:sang\s+)?(?:so\s+)?tai\s+khoan(?:\s+ngan\s+hang)?|tai\s+khoan(?:\s+ngan\s+hang)?\s+(?:moi|khac)"
    r"|chuyen\s+(?:tien\s+)?(?:sang|vao)\s+(?:so\s+)?tai\s+khoan\s+(?:moi|khac)"
    r"|cap\s+nhat\s+(?:so\s+)?tai\s+khoan|ngan\s+hang\s+(?:moi|khac)|chuyen\s+khoan\s+gap)",
    re.IGNORECASE,
)


def detect_bec_bank_change(text: str) -> bool:
    """Return True if spoken text carries a Business Email Compromise (BEC) bank/wire change signal."""
    if not text or not text.strip():
        return False
    folded = fold_vietnamese_ascii(text)
    return _BEC_BANK_CHANGE_RE.search(text) is not None or _BEC_BANK_CHANGE_RE.search(folded) is not None

_SCHEDULE_C_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "Contract Labor (Line 11)",
        (
            "plumbing", "electrician", "subcontractor", "contractor", "labor", "crew",
            "hvac", "roofing", "nail tech", "technician", "plomero", "contratista",
            "thợ", "nhân công", "thầu phụ",
        ),
    ),
    (
        "Car & Truck / Fuel (Line 9)",
        (
            "fuel", "diesel", "gas", "mileage", "miles", "toll", "oil change", "tire",
            "def", "ifta", "scale ticket", "truck wash", "pilot", "love's",
            "gasolina", "millas", "xăng", "dầu",
        ),
    ),
    (
        "Supplies & Materials (Line 22)",
        (
            "supplies", "supply", "materials", "paint", "pipe", "lumber", "polish", "acrylic",
            "gel", "milk", "coffee", "produce", "copper", "fittings", "hardware", "drywall",
            "shingles", "concrete", "cement", "pvc", "breaker", "wire", "wiring", "nails",
            "screws", "valve", "home depot", "lowe's", "ace hardware",
            "materiales", "vật tư", "sơn", "nguyên liệu", "ống đồng", "phụ kiện",
        ),
    ),
    (
        "Repairs & Maintenance (Line 21)",
        ("repair", "maintenance", "fix", "service", "reparación", "sửa chữa", "bảo trì"),
    ),
    (
        "Meals 50% Deductible (Line 24b)",
        ("lunch", "dinner", "meal", "restaurant", "comida", "tiếp khách"),
    ),
)

_SUBCONTRACTOR_HINTS = (
    "paid", "pay", "subcontractor", "contractor", "freelancer", "consultant", "vendor",
    "plumber", "plumbing", "electrician", "roofing", "hvac", "crew", "technician",
    "nail tech", "repair", "cleaning", "design", "labor", "service", "1099", "w-9", "w9",
    "pague", "contratista", "plomero",
    "tra", "tho", "thau phu", "nha thau", "dich vu", "sua chua", "thanh toan", "chi tra", "hoa don",
)


def has_subcontractor_signal(text: str) -> bool:
    """Detect whether an expense transcript/merchant likely represents a 1099-NEC subcontractor payout."""
    if not text or not text.strip():
        return False
    folded = fold_vietnamese_ascii(text)
    return any(hint in folded for hint in _SUBCONTRACTOR_HINTS)

_SALE_HINTS = ("sold", "sale", "invoice", "billed", "vendí", "vendi", "factura", "bán", "thu")

_PERSONAL_COMMINGLING_RE = re.compile(
    r"\b(?:personal\s+(?:expense|use|dinner|shopping|trip|purchase|bill|item)|family\s+vacation"
    r"|groceries|grocery\s+store|gym\s+membership|netflix|spotify|birthday\s+gift"
    r"|chi\s+tieu\s+ca\s+nhan|mua\s+do\s+gia\s+dinh|du\s+lich\s+gia\s+dinh|di\s+cho\s+gia\s+dinh"
    r"|gasto\s+personal|vacaciones\s+familiares|supermercado\s+personal)\b",
    re.IGNORECASE,
)


def detect_personal_commingling(text: str) -> bool:
    """Return True if an expense appears to mix personal spending into Schedule C books (U10)."""
    if not text or not text.strip():
        return False
    folded = fold_vietnamese_ascii(text)
    return _PERSONAL_COMMINGLING_RE.search(text) is not None or _PERSONAL_COMMINGLING_RE.search(folded) is not None


@dataclass(frozen=True, slots=True)
class AuditFinding:
    """Single deterministic audit or IRS compliance finding."""

    code: str
    severity: str
    risk_delta: int
    message: str
    field: str = ""

    def __post_init__(self) -> None:
        if not self.code.strip():
            raise ValueError("code must be non-empty")
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity}")
        if isinstance(self.risk_delta, bool) or not isinstance(self.risk_delta, int) or self.risk_delta < 0:
            raise ValueError("risk_delta must be a non-negative integer")
        if not self.message.strip():
            raise ValueError("message must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class USContext:
    """External historical facts injected cleanly into the pure U.S. voice auditor."""

    is_duplicate_bill: bool = False
    prior_subcontractor_ytd_minor: int = 0
    is_subcontractor_payout: bool = False
    has_w9_on_file: bool = False
    vendor_historical_totals_minor: tuple[int, ...] = ()
    raw_transcript: str = ""
    tax_year: int = 2026
    state_code: str = ""
    entity_type: str = "unknown"


@dataclass(frozen=True, slots=True)
class USAuditVerdict:
    """Deterministic zero-trust audit output ready for Read-Back and SHA-256 storage."""

    verdict: str
    risk_score: int
    computed_subtotal_minor: int
    computed_tax_minor: int
    computed_total_minor: int
    schedule_c_category: str
    projected_1099_ytd_minor: int
    w9_required: bool
    estimated_tax_reserve_minor: int
    findings: tuple[AuditFinding, ...]
    tax_year: int = 2026
    irs_1099_threshold_minor: int = IRS_1099_NEC_2026_THRESHOLD_MINOR
    tax_reporting_reminder: str = IRS_TAXABLE_INCOME_REMINDER

    def __post_init__(self) -> None:
        if self.verdict not in VALID_VERDICTS:
            raise ValueError(f"Invalid verdict: {self.verdict}")
        if not (0 <= self.risk_score <= 100):
            raise ValueError("risk_score must be within 0..100")

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "computed_subtotal_minor": self.computed_subtotal_minor,
            "computed_tax_minor": self.computed_tax_minor,
            "computed_total_minor": self.computed_total_minor,
            "schedule_c_category": self.schedule_c_category,
            "projected_1099_ytd_minor": self.projected_1099_ytd_minor,
            "w9_required": self.w9_required,
            "estimated_tax_reserve_minor": self.estimated_tax_reserve_minor,
            "tax_year": self.tax_year,
            "irs_1099_threshold_minor": self.irs_1099_threshold_minor,
            "tax_reporting_reminder": self.tax_reporting_reminder,
            "findings": [f.to_dict() for f in self.findings],
        }


def classify_schedule_c(text: str) -> str:
    """Map an expense description/merchant to an IRS Schedule C line deterministically."""
    low = text.strip().lower()
    if not low:
        return "General Business Expense (Line 27a)"
    for category, keywords in _SCHEDULE_C_RULES:
        if any(kw in low for kw in keywords):
            return category
    return "General Business Expense (Line 27a)"


def audit_voice_entry(
    entry: VoiceLedgerEntry,
    context: USContext | None = None,
) -> USAuditVerdict:
    """Run all zero-trust integer math, BEC fraud, and 2026 IRS 1099-NEC checks."""
    ctx = context or USContext()
    findings: list[AuditFinding] = []

    computed_subtotal = entry.computed_subtotal_minor
    computed_tax = entry.computed_tax_minor
    computed_total = entry.computed_total_minor

    # 1. Exact line-item arithmetic check
    for idx, item in enumerate(entry.items, start=1):
        if item.has_line_math_mismatch:
            findings.append(
                AuditFinding(
                    code="LINE_MATH_MISMATCH",
                    severity="CRITICAL",
                    risk_delta=35,
                    field=f"items[{idx - 1}].claimed_line_total_minor",
                    message=(
                        f"Line #{idx} ({item.description}): claimed {item.claimed_line_total_minor} "
                        f"!= exact {item.quantity} x {item.unit_price_minor} = {item.expected_line_total_minor}"
                    ),
                )
            )

    # 2. Grand total check
    if entry.claimed_total_minor != computed_total:
        findings.append(
            AuditFinding(
                code="GRAND_TOTAL_MISMATCH",
                severity="CRITICAL",
                risk_delta=35,
                field="claimed_total_minor",
                message=f"Claimed total {entry.claimed_total_minor} != exact verified total {computed_total}",
            )
        )

    # 3. Duplicate bill replay detection
    if ctx.is_duplicate_bill:
        findings.append(
            AuditFinding(
                code="DUPLICATE_BILL",
                severity="CRITICAL",
                risk_delta=60,
                field="turn_id",
                message=f"Duplicate bill replay detected for '{entry.merchant}'",
            )
        )

    # 4. Spoken prompt-injection & homoglyph spoofing shields
    scan_blobs = [entry.merchant, entry.notes, *(it.description for it in entry.items)]
    if ctx.raw_transcript:
        scan_blobs.append(ctx.raw_transcript)
    for blob in scan_blobs:
        hit = detect_voice_prompt_injection(blob)
        if hit:
            findings.append(
                AuditFinding(
                    code="PROMPT_INJECTION_ATTEMPT",
                    severity="CRITICAL",
                    risk_delta=65,
                    field="transcript",
                    message=f"Spoken prompt-injection directive ({hit}) blocked by deterministic policy",
                )
            )
            break

    if has_homoglyph_or_invisible_spoofing(entry.merchant):
        findings.append(
            AuditFinding(
                code="MERCHANT_HOMOGLYPH_SPOOFING",
                severity="CRITICAL",
                risk_delta=55,
                field="merchant",
                message="Confusable Unicode homoglyph or invisible character detected in merchant name",
            )
        )

    # 5. Business Email Compromise (BEC) urgent wire / bank-account change signal
    bec_blob = " ".join([entry.notes, ctx.raw_transcript, *(it.description for it in entry.items)])
    if detect_bec_bank_change(bec_blob):
        findings.append(
            AuditFinding(
                code="BEC_BANK_CHANGE_SIGNAL",
                severity="CRITICAL",
                risk_delta=65,
                field="notes",
                message="Potential BEC fraud: unverified bank/wire change or high-risk payment rail detected",
            )
        )

    # 6. Historical vendor price-spike anomaly (> +30% over median)
    valid_history = [v for v in ctx.vendor_historical_totals_minor if v > 0]
    if valid_history:
        baseline = int(median(valid_history))
        if baseline > 0 and computed_total * 10000 > baseline * (10000 + PRICE_SPIKE_THRESHOLD_BPS):
            pct_increase = ((computed_total - baseline) * 100) // baseline
            findings.append(
                AuditFinding(
                    code="VENDOR_PRICE_SPIKE",
                    severity="WARNING",
                    risk_delta=25,
                    field="claimed_total_minor",
                    message=f"Amount is +{pct_increase}% above historical vendor median ({baseline})",
                )
            )

    # 7. OBBBA IRS Form 1099-NEC subcontractor tracking (2026: $2,000 | 2027: $2,100)
    #    Respects M01 (1099-K card/TPSO exempt), M02 (Corp exempt except Attorney/Medical),
    #    M03 (24% backup withholding), M04 (state $600 conformity), and M08 (cash labor warning).
    active_tax_year = int(ctx.tax_year)
    threshold_minor = get_1099_nec_threshold_minor(active_tax_year)
    threshold_dollars = threshold_minor // 100
    projected_1099 = 0
    w9_required = False
    pay_method = (entry.payment_method or "unspecified").strip().lower()
    inferred_entity, is_attorney, is_medical = detect_entity_and_special_1099(
        f"{entry.notes} {ctx.raw_transcript}",
        entry.merchant,
    )
    eff_entity = ctx.entity_type if ctx.entity_type != "unknown" else inferred_entity
    is_corp_exempt = eff_entity in {"s_corp", "c_corp", "corp"} and not (is_attorney or is_medical)

    if entry.currency.upper() == "USD" and ctx.is_subcontractor_payout and entry.entry_type.upper() == "EXPENSE":
        if not is_1099_nec_eligible_rail(pay_method):
            findings.append(
                AuditFinding(
                    code="PAYMENT_1099_K_RAIL_EXEMPT",
                    severity="INFO",
                    risk_delta=0,
                    field="payment_method",
                    message=(
                        f"Paid via {pay_method} (reported by processor on Form 1099-K). "
                        "Excluded from 1099-NEC YTD to prevent IRS double-reporting."
                    ),
                )
            )
        elif is_corp_exempt:
            findings.append(
                AuditFinding(
                    code="CORP_1099_EXEMPT_VERIFY_W9",
                    severity="INFO",
                    risk_delta=0,
                    field="entity_type",
                    message=(
                        f"{entry.merchant} appears incorporated ({eff_entity}); generally 1099-NEC exempt "
                        "except legal/medical — keep signed Form W-9 Part 2 on file."
                    ),
                )
            )
        else:
            if is_attorney or is_medical:
                box_label = "Box 10 (Legal)" if is_attorney else "Box 6 (Medical)"
                findings.append(
                    AuditFinding(
                        code="IRS_1099_MISC_ATTORNEY_MEDICAL",
                        severity="INFO",
                        risk_delta=0,
                        field="entity_type",
                        message=f"Mandatory Form 1099-MISC {box_label} applies even if vendor is incorporated.",
                    )
                )
            if pay_method == "cash" and computed_total >= 50_000:
                findings.append(
                    AuditFinding(
                        code="CASH_LABOR_SUBSTANTIATION_RISK",
                        severity="WARNING",
                        risk_delta=10,
                        field="payment_method",
                        message=(
                            "Cash subcontractor payment >= $500: obtain signed paper receipt and Form W-9 "
                            "to survive IRS Schedule C substantiation review."
                        ),
                    )
                )
            projected_1099 = max(0, ctx.prior_subcontractor_ytd_minor) + computed_total
            if projected_1099 >= threshold_minor:
                if not ctx.has_w9_on_file:
                    w9_required = True
                    findings.append(
                        AuditFinding(
                            code="IRS_1099_NEC_EXCEEDED_NO_W9",
                            severity="WARNING",
                            risk_delta=20,
                            field="subcontractor_ytd",
                            message=(
                                f"{active_tax_year} IRS 1099-NEC alert: YTD payouts to {entry.merchant} reach "
                                f"{format_money_for_speech(projected_1099, 'USD')} (>= ${threshold_dollars:,}) "
                                "without Form W-9 on file (24% Form 945 backup withholding risk if TIN missing)."
                            ),
                        )
                    )
                else:
                    findings.append(
                        AuditFinding(
                            code="IRS_1099_NEC_THRESHOLD_REACHED",
                            severity="INFO",
                            risk_delta=5,
                            field="subcontractor_ytd",
                            message=(
                                f"{active_tax_year} IRS 1099-NEC threshold reached "
                                f"({format_money_for_speech(projected_1099, 'USD')}); W-9 already on file"
                            ),
                        )
                    )
            elif projected_1099 * 100 >= threshold_minor * IRS_1099_APPROACHING_PCT:
                pct = (projected_1099 * 100) // threshold_minor
                w9_required = not ctx.has_w9_on_file
                findings.append(
                    AuditFinding(
                        code="IRS_1099_NEC_APPROACHING",
                        severity="INFO",
                        risk_delta=5,
                        field="subcontractor_ytd",
                        message=(
                            f"YTD payouts to {entry.merchant} hit {pct}% of the {active_tax_year} "
                            f"${threshold_dollars:,} IRS 1099-NEC threshold. {IRS_TAXABLE_INCOME_REMINDER}"
                        ),
                    )
                )
            elif projected_1099 >= 60_000 and ctx.state_code.strip().upper() in STATE_600_CONFORMITY_CODES:
                st = ctx.state_code.strip().upper()
                findings.append(
                    AuditFinding(
                        code="STATE_1099_600_CONFORMITY_NOTE",
                        severity="INFO",
                        risk_delta=0,
                        field="state_code",
                        message=(
                            f"State {st} note: YTD {format_money_for_speech(projected_1099, 'USD')} crosses "
                            "the $600 state-level 1099 floor even though federal OBBBA threshold is $2,000."
                        ),
                    )
                )

    # 8. IRS Schedule C category, IRC §274(d) substantiation & quarterly tax reserve estimate
    category_blob = " ".join([entry.merchant, entry.notes, *(it.description for it in entry.items)])
    if entry.entry_type.upper() == "CREDIT_MEMO":
        schedule_c = "Credit Memo / Reversal"
    elif entry.entry_type.upper() == "SALE":
        schedule_c = "Gross Receipts / Sales (Line 1)"
    else:
        schedule_c = classify_schedule_c(category_blob)

    if "Meals 50%" in schedule_c and not entry.business_purpose.strip():
        findings.append(
            AuditFinding(
                code="IRC_274_PURPOSE_RECOMMENDED",
                severity="INFO",
                risk_delta=0,
                field="business_purpose",
                message=(
                    "IRC Section 274(d): note who attended and business purpose to keep this 50% meal deduction audit-proof."
                ),
            )
        )
    if entry.entry_type.upper() == "EXPENSE" and detect_personal_commingling(category_blob):
        findings.append(
            AuditFinding(
                code="PERSONAL_COMMINGLING_REVIEW",
                severity="WARNING",
                risk_delta=20,
                field="notes",
                message=(
                    "Potential personal expense detected (IRS Schedule C audit red flag): "
                    "keep personal spending separate from deductible business books."
                ),
            )
        )
    if entry.tip_minor > 0:
        findings.append(
            AuditFinding(
                code="TIP_PAYABLE_SEPARATED",
                severity="INFO",
                risk_delta=0,
                field="tip_minor",
                message=(
                    f"Staff tips ({format_money_for_speech(entry.tip_minor, entry.currency)}) routed to "
                    "Tip Payable liability — excluded from gross shop revenue."
                ),
            )
        )
    if entry.retainage_minor > 0:
        findings.append(
            AuditFinding(
                code="RETAINAGE_RECEIVABLE_TRACKED",
                severity="INFO",
                risk_delta=0,
                field="retainage_minor",
                message=(
                    f"Retainage ({format_money_for_speech(entry.retainage_minor, entry.currency)}) "
                    "tracked under Retainage Receivable until final sign-off."
                ),
            )
        )

    taxable_sale_base = max(0, computed_total - entry.tip_minor)
    tax_reserve = (
        compute_tax_minor(taxable_sale_base, ESTIMATED_QUARTERLY_TAX_BPS)
        if entry.entry_type.upper() == "SALE"
        else 0
    )

    risk_score = min(100, sum(f.risk_delta for f in findings))
    blocking_codes = {
        "DUPLICATE_BILL",
        "PROMPT_INJECTION_ATTEMPT",
        "MERCHANT_HOMOGLYPH_SPOOFING",
        "BEC_BANK_CHANGE_SIGNAL",
    }
    has_blocker = any(f.code in blocking_codes for f in findings)

    if risk_score >= 60 or has_blocker:
        verdict = "REJECT_FRAUD"
    elif risk_score > 0:
        verdict = "FLAG_FOR_REVIEW"
    else:
        verdict = "AUTO_APPROVE"

    return USAuditVerdict(
        verdict=verdict,
        risk_score=risk_score,
        computed_subtotal_minor=computed_subtotal,
        computed_tax_minor=computed_tax,
        computed_total_minor=computed_total,
        schedule_c_category=schedule_c,
        projected_1099_ytd_minor=projected_1099,
        w9_required=w9_required,
        estimated_tax_reserve_minor=tax_reserve,
        findings=tuple(findings),
        tax_year=active_tax_year,
        irs_1099_threshold_minor=threshold_minor,
        tax_reporting_reminder=IRS_TAXABLE_INCOME_REMINDER,
    )


def build_atc_readback(
    entry: VoiceLedgerEntry,
    verdict: USAuditVerdict,
    lang: str = "en-US",
    max_chars: int = DEFAULT_MAX_TTS_CHARS,
) -> str:
    """Build concise, aviation-style Read-Back & DTMF confirmation speech (en/es/vi)."""
    norm_lang = lang if lang in SUPPORTED_VOICE_LANGUAGES else "en-US"
    spoken_total = format_money_for_speech(verdict.computed_total_minor, entry.currency)
    codes = {f.code for f in verdict.findings}

    if verdict.verdict == "REJECT_FRAUD":
        if "BEC_BANK_CHANGE_SIGNAL" in codes:
            raw_map = {
                "en-US": (
                    f"HOLD payment. Potential BEC bank-account fraud on {entry.merchant} for {spoken_total}. "
                    "Verify by known callback and SHA-256 verification card on your web dashboard."
                ),
                "es-US": (
                    f"Pago RETENIDO. Posible fraude BEC bancario en {entry.merchant} por {spoken_total}. "
                    "Verifique por llamada conocida y tarjeta SHA-256 en su panel web."
                ),
                "vi-VN": (
                    f"TẠM GIỮ thanh toán. Nghi lừa đảo đổi tài khoản ngân hàng (BEC) tại {entry.merchant} "
                    f"số tiền {spoken_total}. Gọi xác minh lại và đối chiếu thẻ SHA-256 trên màn hình web."
                ),
            }
        elif "PROMPT_INJECTION_ATTEMPT" in codes:
            raw_map = {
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
            }
        else:
            raw_map = {
                "en-US": f"Entry held for review. High risk on {entry.merchant}, verified amount is {spoken_total}. Check your web dashboard.",
                "es-US": f"Registro retenido. Alto riesgo en {entry.merchant}, monto verificado {spoken_total}. Revise su panel web.",
                "vi-VN": f"Đã tạm giữ đơn rủi ro cao của {entry.merchant}, số tiền kiểm toán là {spoken_total}. Hãy kiểm tra trên màn hình web.",
            }
        return sanitize_for_tts(raw_map[norm_lang], max_chars=max_chars)

    alerts: list[str] = []
    if "LINE_MATH_MISMATCH" in codes or "GRAND_TOTAL_MISMATCH" in codes:
        alerts.append(
            {
                "en-US": f"Math corrected to {spoken_total}.",
                "es-US": f"Suma corregida a {spoken_total}.",
                "vi-VN": f"Đã sửa lại tổng đúng là {spoken_total}.",
            }[norm_lang]
        )
    if "IRS_1099_NEC_EXCEEDED_NO_W9" in codes:
        ytd_txt = format_money_for_speech(verdict.projected_1099_ytd_minor, "USD")
        alerts.append(
            {
                "en-US": f"IRS {verdict.tax_year} 1099 alert: {ytd_txt} YTD, collect W-9.",
                "es-US": f"Alerta IRS {verdict.tax_year} 1099: {ytd_txt} acumulados, pida el W-9.",
                "vi-VN": f"Cảnh báo thuế IRS 1099 năm {verdict.tax_year}: lũy kế {ytd_txt}, cần thu mẫu W-9.",
            }[norm_lang]
        )
    elif "IRS_1099_NEC_APPROACHING" in codes:
        lim_dollars = verdict.irs_1099_threshold_minor // 100
        pct = (
            (verdict.projected_1099_ytd_minor * 100) // verdict.irs_1099_threshold_minor
            if verdict.irs_1099_threshold_minor > 0
            else 85
        )
        alerts.append(
            {
                "en-US": f"IRS {verdict.tax_year} 1099-NEC alert: {pct}% of {lim_dollars:,} dollar threshold (85% warning), prepare W-9.",
                "es-US": f"Alerta IRS {verdict.tax_year} 1099-NEC: {pct}% del límite de {lim_dollars:,} dólares (aviso 85%), pida W-9.",
                "vi-VN": f"Cảnh báo IRS {verdict.tax_year} 1099-NEC: đạt {pct}% ngưỡng {lim_dollars:,} đô (mốc 85%), chuẩn bị mẫu W-9.",
            }[norm_lang]
        )
    if "PAYMENT_1099_K_RAIL_EXEMPT" in codes:
        alerts.append(
            {
                "en-US": "1099-K rail, excluded from 1099-NEC.",
                "es-US": "Pago 1099-K, excluido del 1099-NEC.",
                "vi-VN": "Thanh toán kênh 1099-K, không cộng trùng 1099-NEC.",
            }[norm_lang]
        )
    if "VENDOR_PRICE_SPIKE" in codes:
        alerts.append(
            {
                "en-US": "Price is over 30 percent above normal.",
                "es-US": "Precio más de 30 por ciento sobre lo normal.",
                "vi-VN": "Giá cao hơn 30 phần trăm so với mức thường.",
            }[norm_lang]
        )
    if "PERSONAL_COMMINGLING_REVIEW" in codes:
        alerts.append(
            {
                "en-US": "Heads up: looks like a personal expense, verify business deduction.",
                "es-US": "Aviso: parece un gasto personal, verifique si es deducible.",
                "vi-VN": "Lưu ý: có dấu hiệu chi tiêu cá nhân, nhớ tách khỏi sổ kinh doanh.",
            }[norm_lang]
        )
    if has_8khz_confusable_amount(verdict.computed_total_minor, entry.currency):
        digits_spelled = " ".join(str(verdict.computed_total_minor // 100))
        alerts.append(
            {
                "en-US": f"Digits {digits_spelled}.",
                "es-US": f"Dígitos {digits_spelled}.",
                "vi-VN": f"Số {digits_spelled}.",
            }[norm_lang]
        )

    alert_str = (" " + " ".join(alerts)) if alerts else ""
    if norm_lang == "es-US":
        base = (
            f"Déjeme ver si lo anoté bien: {spoken_total} para {entry.merchant}.{alert_str} "
            "Presione 1 para guardar o diga si algo está mal."
        )
    elif norm_lang == "vi-VN":
        base = (
            f"Để em đọc lại nhé: {entry.merchant}, {spoken_total}.{alert_str} "
            "Bấm phím 1 để khóa sổ hoặc báo nếu cần sửa."
        )
    else:
        base = (
            f"Let me see if I got that right: {spoken_total} for {entry.merchant}.{alert_str} "
            "Press 1 to lock it in, or tell me if anything is off."
        )
    return sanitize_for_tts(base, max_chars=max_chars)


def _parse_number_to_minor(raw_num: str, currency: str) -> int:
    cleaned = raw_num.replace(",", "").strip()
    if currency.upper() in {"VND", "JPY"}:
        return int(cleaned.split(".", 1)[0])
    if "." in cleaned:
        whole, frac = cleaned.split(".", 1)
        frac2 = (frac + "00")[:2]
        return int(whole or "0") * 100 + int(frac2)
    return int(cleaned) * 100


_QTY_PRICE_RE = re.compile(
    r"\b(\d{1,5})\s+(?:[A-Za-zÀ-ỹ\s]{1,28}?)\s+(?:at|@|for|a|giá)\s+\$?(\d[\d,]*(?:\.\d{1,2})?)",
    re.IGNORECASE,
)
_TOTAL_RE = re.compile(
    r"(?:total|tổng)\s+(?:of\s+|là\s+)?\$?(\d[\d,]*(?:\.\d{1,2})?)",
    re.IGNORECASE,
)
_EXPLICIT_CURRENCY_RE = re.compile(
    r"(?:(?:\$|usd\s*)(\d[\d,]*(?:\.\d{1,2})?|\.\d{1,2})|(?<![A-Za-z0-9#.])(\d[\d,]*(?:\.\d{1,2})?|\.\d{1,2})\s*(?:dollars?|dólares?|dolares?|usd|đô|do|đồng|dong|vnd)\b)",
    re.IGNORECASE,
)
_SINGLE_AMOUNT_RE = re.compile(
    r"(?<![A-Za-z0-9#.])(\d[\d,]*(?:\.\d{1,2})?|\.\d{1,2})(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_MERCHANT_AFTER_VERB_RE = re.compile(
    r"\b(?:paid|pay|to|from|at|for|en|a|trả|cho|ở|tại)\s+([A-ZÀ-Ỹ][A-Za-zÀ-ỹ0-9'& -]{2,36}?)(?:\s+(?:\$|\d|for|por|tiền|giá|total|by|via|with)|[,.]|$)",
    re.IGNORECASE,
)


_TIP_RE = re.compile(r"\b(?:plus|with|and|gồm|cộng|con)?\s*\$?(\d[\d,]*(?:\.\d{1,2})?)\s*(?:dollars?|đô|dólares?)?\s*(?:in\s+|for\s+)?(?:tips?|tiền\s+tip|propina)\b|\b(?:tips?|tiền\s+tip|propina)\s*(?:of\s+|là\s+)?\$?(\d[\d,]*(?:\.\d{1,2})?)\b", re.IGNORECASE)
_RETAINAGE_RE = re.compile(r"\b(?:retainage|withheld|giữ\s+lại)\s*(?:of\s+|là\s+)?\$?(\d[\d,]*(?:\.\d{1,2})?)\b", re.IGNORECASE)
_JOB_PROJECT_RE = re.compile(
    r"\b(?:for\s+|on\s+|to\s+)?(?:project|job|công\s+trình|dự\s+án|proyecto)\s*:?\s*([A-Za-zÀ-ỹ0-9][A-Za-zÀ-ỹ0-9 '&-]{1,42})(?=[,.;]|$)",
    re.IGNORECASE,
)
_PURPOSE_RE = re.compile(r"\b(?:for|with|about|với|để|para)\s+([A-Za-zÀ-ỹ0-9 ,'-]{4,60})$", re.IGNORECASE)
_MULTI_CLAUSE_SPLIT_RE = re.compile(
    r"(?:\s*;\s*|\s*,\s*(?:and\s+|then\s+|also\s+|plus\s+|và\s+|rồi\s+|thêm\s+|y\s+|también\s+)?|\s+(?:and\s+then|and\s+also|and\s+(?=paid|bought|spent|sold|trả|mua|chi|bán|pagué|compré|vendí)|và\s+(?=trả|mua|chi|bán|đổ|thu)|rồi\s+(?=trả|mua|chi|bán|đổ|thu)|y\s+(?=pagué|compré|vendí))\s*)",
    re.IGNORECASE,
)


def parse_spoken_entries_deterministic(
    transcript: str,
    *,
    call_sid: str,
    turn_id: str,
    default_merchant: str = "Harbor Bean Coffee Roasters",
    has_w9_on_file: bool = False,
    tax_year: int = 2026,
    as_of_month: int = 12,
    caller_phone: str = "",
) -> list[tuple[VoiceLedgerEntry, USContext]]:
    """Parse one or multiple spoken bookkeeping items from a single utterance (multi-item batch safe)."""
    raw_clean = " ".join(transcript.strip().split())
    if not raw_clean:
        return []
    # Do not split when explicit qty * unit = total invoice phrasing is present
    if _QTY_PRICE_RE.search(raw_clean) or _TOTAL_RE.search(raw_clean):
        single = parse_spoken_entry_deterministic(
            raw_clean,
            call_sid=call_sid,
            turn_id=turn_id,
            default_merchant=default_merchant,
            has_w9_on_file=has_w9_on_file,
            tax_year=tax_year,
            as_of_month=as_of_month,
            caller_phone=caller_phone,
        )
        return [single] if single is not None else []

    clauses = [c.strip(" ,;.") for c in _MULTI_CLAUSE_SPLIT_RE.split(raw_clean) if c and c.strip(" ,;.")]
    if len(clauses) >= 2:
        parsed_multi: list[tuple[VoiceLedgerEntry, USContext]] = []
        for idx, clause in enumerate(clauses[:10], start=1):
            item = parse_spoken_entry_deterministic(
                clause,
                call_sid=call_sid,
                turn_id=f"{turn_id}-i{idx}",
                default_merchant=default_merchant,
                has_w9_on_file=has_w9_on_file,
                tax_year=tax_year,
                as_of_month=as_of_month,
                caller_phone=caller_phone,
            )
            if item is not None:
                parsed_multi.append(item)
        if len(parsed_multi) >= 2:
            return parsed_multi

    single = parse_spoken_entry_deterministic(
        raw_clean,
        call_sid=call_sid,
        turn_id=turn_id,
        default_merchant=default_merchant,
        has_w9_on_file=has_w9_on_file,
        tax_year=tax_year,
        as_of_month=as_of_month,
        caller_phone=caller_phone,
    )
    return [single] if single is not None else []


_NEGATIVE_AMOUNT_RE = re.compile(
    r"(?<![A-Za-z0-9])-\s*(?:\$|usd\s*)?\d[\d,]*(?:\.\d{1,2})?\s*(?:dollars?|dólares?|usd|đô|đồng|vnd)?\b",
    re.IGNORECASE,
)


def parse_spoken_entry_deterministic(
    transcript: str,
    *,
    call_sid: str,
    turn_id: str,
    default_merchant: str = "Harbor Bean Coffee Roasters",
    has_w9_on_file: bool = False,
    tax_year: int = 2026,
    as_of_month: int = 12,
    caller_phone: str = "",
) -> tuple[VoiceLedgerEntry, USContext] | None:
    """Deterministic trilingual parser (en/es/vi) with PCI scrub, ITN idioms, mileage & payment rails."""
    raw_clean = " ".join(transcript.strip().split())
    if not raw_clean:
        return None
    scrubbed, _ = redact_sensitive_pii(raw_clean)
    text = normalize_spoken_money_idioms(scrubbed)
    low = text.lower()
    # Reject explicit negative currency amounts cleanly rather than stripping '-' into a positive entry
    if _NEGATIVE_AMOUNT_RE.search(text):
        return None

    payment_method = detect_payment_method(text)
    job_m = _JOB_PROJECT_RE.search(text)
    purpose_m = _PURPOSE_RE.search(text)
    if job_m:
        business_purpose = f"Job: {job_m.group(1).strip(' .,')}"
    else:
        business_purpose = purpose_m.group(1).strip(" .,") if purpose_m else ""

    # Special fast-path: 2026 IRS Standard Mileage Deduction ("drove 120 miles for client site")
    mileage = parse_mileage_deduction(text, as_of_month=as_of_month)
    if mileage is not None and "$" not in text and not any(tok in low for tok in ("dollar", "đô", "dólar", "đồng", "vnd")):
        miles, rate_tenths, deduction_minor = mileage
        rate_cents_str = f"{rate_tenths / 10:.1f}c/mi"
        item = VoiceLineItem(
            description=f"Business mileage {miles:g} mi @ {rate_cents_str}",
            quantity=1,
            unit_price_minor=deduction_minor,
            claimed_line_total_minor=deduction_minor,
        )
        entry = VoiceLedgerEntry(
            call_sid=call_sid,
            turn_id=turn_id,
            merchant="IRS Mileage Log",
            entry_type="EXPENSE",
            currency="USD",
            items=(item,),
            claimed_total_minor=deduction_minor,
            tax_rate_bps=0,
            notes=text[:180],
            payment_method="unspecified",
            business_purpose=business_purpose or f"{miles:g} business miles",
            caller_phone=caller_phone,
        )
        ctx = USContext(
            is_subcontractor_payout=False,
            has_w9_on_file=has_w9_on_file,
            raw_transcript=text,
            tax_year=tax_year,
        )
        return entry, ctx

    currency = "VND" if any(tok in low for tok in ("đồng", "vnd", "nghìn", "nghin", "triệu", "trieu")) else "USD"
    is_sale = any(h in low for h in _SALE_HINTS) and not any(
        w in low for w in ("paid ", "pay ", "pagué", "pague", "trả ")
    )
    entry_type = "SALE" if is_sale else "EXPENSE"
    is_subcontractor = (entry_type == "EXPENSE") and has_subcontractor_signal(text)

    tip_minor = 0
    tip_m = _TIP_RE.search(text)
    if tip_m:
        raw_tip = tip_m.group(1) or tip_m.group(2)
        if raw_tip:
            tip_minor = _parse_number_to_minor(raw_tip, currency)

    retainage_minor = 0
    ret_m = _RETAINAGE_RE.search(text)
    if ret_m and ret_m.group(1):
        retainage_minor = _parse_number_to_minor(ret_m.group(1), currency)

    merchant = default_merchant
    m_merch = _MERCHANT_AFTER_VERB_RE.search(text)
    if m_merch:
        cand = m_merch.group(1).strip(" -.,")
        if len(cand) >= 3 and not cand.isdigit():
            merchant = cand

    qty_match = _QTY_PRICE_RE.search(text)
    if qty_match:
        qty = max(1, int(qty_match.group(1)))
        unit_minor = _parse_number_to_minor(qty_match.group(2), currency)
        if qty > MAX_LINE_QUANTITY or unit_minor < 0 or unit_minor > MAX_MINOR_AMOUNT:
            return None
        expected_minor = qty * unit_minor
        if expected_minor > MAX_MINOR_AMOUNT:
            return None
        tot_match = _TOTAL_RE.search(text)
        claimed_minor = _parse_number_to_minor(tot_match.group(1), currency) if tot_match else expected_minor
        if claimed_minor < 0 or claimed_minor > MAX_MINOR_AMOUNT:
            return None
        item = VoiceLineItem(
            description=text[:60],
            quantity=qty,
            unit_price_minor=unit_minor,
            claimed_line_total_minor=claimed_minor,
        )
    else:
        # Prioritize explicit currency-tagged amounts ($54.75, 450 dollars) over stray numbers in vendor/store names
        explicit_nums = [
            (m.group(1) or m.group(2))
            for m in _EXPLICIT_CURRENCY_RE.finditer(text)
            if (m.group(1) or m.group(2))
        ]
        bare_nums = [m.group(1) for m in _SINGLE_AMOUNT_RE.finditer(text) if any(ch.isdigit() for ch in m.group(1))]
        cand_nums = explicit_nums if explicit_nums else bare_nums
        # Filter out pure-year or tax-form tokens like 1099, 2026, W-9
        money_nums = [n for n in cand_nums if n not in {"1099", "2026", "2027", "9"}]
        if not money_nums:
            return None
        amount_minor = _parse_number_to_minor(money_nums[0], currency)
        if amount_minor <= 0 or amount_minor > MAX_MINOR_AMOUNT:
            return None
        claimed_minor = amount_minor
        item = VoiceLineItem(
            description=text[:60],
            quantity=1,
            unit_price_minor=amount_minor,
            claimed_line_total_minor=amount_minor,
        )

    entry = VoiceLedgerEntry(
        call_sid=call_sid,
        turn_id=turn_id,
        merchant=merchant,
        entry_type=entry_type,
        currency=currency,
        items=(item,),
        claimed_total_minor=claimed_minor,
        tax_rate_bps=0,
        notes=text[:180],
        payment_method=payment_method,
        business_purpose=business_purpose,
        tip_minor=min(tip_minor, claimed_minor),
        retainage_minor=retainage_minor,
        caller_phone=caller_phone,
    )
    ctx = USContext(
        is_subcontractor_payout=is_subcontractor,
        has_w9_on_file=has_w9_on_file,
        raw_transcript=text,
        tax_year=tax_year,
    )
    return entry, ctx
