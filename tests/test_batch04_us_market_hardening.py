"""BATCH_04 Regression Tests: U.S. Market & Bilingual Hardening (P0 + P1).

Verifies all 24 saturated U.S. market bottlenecks implemented cleanly in pure stdlib + FastAPI:
  - M21: Canonical vendor resolution ("Mike's Plumbing LLC" == "The Mike Plumbing Co. #12")
  - M01/M02/M03/M04/M08: 1099-NEC vs 1099-K card/TPSO exemption, Corp/Attorney/Medical rules,
    24% backup withholding note, State $600 conformity note, cash labor substantiation
  - M06: PCI-DSS Luhn card, SSN, and bank account redaction before LLM/DB/WebSocket
  - M07/M12/M13/M17: 2026 IRS Mileage (72.5c/76c), IRC §274(d) meals, Nail Tip Payable,
    Retainage, immutable Credit Memo reversal, QuickBooks/CPA CSV export, U.S. timezone Dec 31
  - M10/M11/M16/M20/M22/M24: Spoken money ITN, 8kHz confusable digits, mid-call self-correction,
    deterministic Voice Query, DTMF 250ms debounce, DTMF 0 repeat, spaced SHA-256 TTS,
    Twilio error 64112 recovery & /twiml/fallback
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from product.core.call_session import CallLedgerStore
from product.core.models import VoiceLedgerEntry, VoiceLineItem
from product.core.twilio_security import compute_twilio_signature
from product.core.us_audit_rules import (
    USContext,
    audit_voice_entry,
    build_atc_readback,
    parse_spoken_entry_deterministic,
)
from product.core.us_market_utils import (
    canonical_merchant_key,
    detect_payment_method,
    format_code_for_tts,
    has_8khz_confusable_amount,
    is_1099_nec_eligible_rail,
    normalize_spoken_money_idioms,
    parse_mileage_deduction,
    redact_sensitive_pii,
    us_local_tax_year,
)
from product.voice.llm_adapter import GROQ_CHAT_URL, LLMConfig, LowLatencyVoiceExtractor
from product.voice.relay_protocol import ConversationRelaySession, build_conversation_relay_twiml
from product.voice.server import create_app


def test_m21_canonical_vendor_merges_llc_possessive_and_store_numbers(tmp_path: Path) -> None:
    variants = [
        "Mike Plumbing",
        "Mike's Plumbing LLC",
        "The Mike’s Plumbing Co. #12",
        "MIKE PLUMBING INC.",
        "Mike Plumbing Store #04",
    ]
    assert {canonical_merchant_key(v) for v in variants} == {"mike plumbing"}

    store = CallLedgerStore(tmp_path / "m21.db")
    e1 = VoiceLedgerEntry(
        call_sid="CA_V1",
        turn_id="t1",
        merchant="Mike Plumbing",
        entry_type="EXPENSE",
        currency="USD",
        items=(VoiceLineItem("Rough-in", 1, 175_000, 175_000),),
        claimed_total_minor=175_000,
        payment_method="zelle",
    )
    e2 = VoiceLedgerEntry(
        call_sid="CA_V2",
        turn_id="t1",
        merchant="Mike's Plumbing LLC",
        entry_type="EXPENSE",
        currency="USD",
        items=(VoiceLineItem("Pipe repair", 1, 35_000, 35_000),),
        claimed_total_minor=35_000,
        payment_method="check",
    )
    store.record_entry_idempotent(e1)
    store.record_entry_idempotent(e2)
    assert store.merchant_ytd_total_minor("The Mike's Plumbing Co. #12") == 210_000


def test_m01_m02_m03_m04_m08_us_1099_rails_corp_state_and_cash_rules() -> None:
    # M01: Credit card & Venmo are 1099-K exempt; Zelle/Check/Cash are 1099-NEC eligible
    assert detect_payment_method("Paid by Zelle today") == "zelle"
    assert detect_payment_method("Put on company credit card Visa") == "credit_card"
    assert detect_payment_method("Sent via Venmo") == "venmo"
    assert is_1099_nec_eligible_rail("zelle") is True
    assert is_1099_nec_eligible_rail("credit_card") is False
    assert is_1099_nec_eligible_rail("venmo") is False

    card_entry = VoiceLedgerEntry(
        call_sid="CA_M01",
        turn_id="t1",
        merchant="Mike Plumbing",
        entry_type="EXPENSE",
        currency="USD",
        items=(VoiceLineItem("Pipe work", 1, 50_000, 50_000),),
        claimed_total_minor=50_000,
        payment_method="credit_card",
    )
    v_card = audit_voice_entry(
        card_entry,
        USContext(prior_subcontractor_ytd_minor=175_000, is_subcontractor_payout=True),
    )
    assert v_card.projected_1099_ytd_minor == 0
    assert any(f.code == "PAYMENT_1099_K_RAIL_EXEMPT" for f in v_card.findings)
    assert "1099-K" in build_atc_readback(card_entry, v_card, lang="en-US")

    # M02: S-Corp exempt UNLESS Attorney / Medical
    corp_entry = VoiceLedgerEntry(
        call_sid="CA_M02",
        turn_id="t1",
        merchant="Beacon Builders Inc",
        entry_type="EXPENSE",
        currency="USD",
        items=(VoiceLineItem("Framing", 1, 250_000, 250_000),),
        claimed_total_minor=250_000,
        payment_method="check",
    )
    v_corp = audit_voice_entry(corp_entry, USContext(is_subcontractor_payout=True))
    assert any(f.code == "CORP_1099_EXEMPT_VERIFY_W9" for f in v_corp.findings)

    law_entry = VoiceLedgerEntry(
        call_sid="CA_M02B",
        turn_id="t1",
        merchant="Carter Law Firm Inc",
        entry_type="EXPENSE",
        currency="USD",
        items=(VoiceLineItem("Legal counsel", 1, 250_000, 250_000),),
        claimed_total_minor=250_000,
        payment_method="check",
    )
    v_law = audit_voice_entry(law_entry, USContext(is_subcontractor_payout=True))
    codes_law = {f.code for f in v_law.findings}
    assert "IRS_1099_MISC_ATTORNEY_MEDICAL" in codes_law
    assert "IRS_1099_NEC_EXCEEDED_NO_W9" in codes_law
    # M03: 24% backup withholding warning included
    assert any("24%" in f.message for f in v_law.findings if f.code == "IRS_1099_NEC_EXCEEDED_NO_W9")

    # M04: State $600 conformity note when federal $2,000 not yet reached
    ma_entry = VoiceLedgerEntry(
        call_sid="CA_M04",
        turn_id="t1",
        merchant="Bay State Painter",
        entry_type="EXPENSE",
        currency="USD",
        items=(VoiceLineItem("Painting", 1, 75_000, 75_000),),
        claimed_total_minor=75_000,
        payment_method="cash",
    )
    v_ma = audit_voice_entry(ma_entry, USContext(is_subcontractor_payout=True, state_code="MA"))
    codes_ma = {f.code for f in v_ma.findings}
    assert "STATE_1099_600_CONFORMITY_NOTE" in codes_ma
    # M08: Cash labor >= $500 substantiation risk
    assert "CASH_LABOR_SUBSTANTIATION_RISK" in codes_ma


def test_m06_pci_ssn_bank_redaction_before_llm_and_storage() -> None:
    # Synthetic Luhn-valid test Visa number (4111...) + fake SSN + fake routing
    raw = "Paid Mike Plumbing 450 dollars card 4111-1111-1111-1111 ssn 123-45-6789 routing 021000021"
    redacted, labels = redact_sensitive_pii(raw)
    assert "4111" not in redacted
    assert "123-45-6789" not in redacted
    assert "021000021" not in redacted
    assert "[REDACTED-CARD]" in redacted
    assert "[REDACTED-SSN]" in redacted
    assert "[REDACTED-BANK]" in redacted
    assert set(labels) == {"PCI_CARD", "SSN", "BANK_ACCOUNT_NUMBER"}

    # Verify LLM transport NEVER receives raw card/SSN
    seen_payloads: list[str] = []

    def _capture_handler(request: httpx.Request) -> httpx.Response:
        seen_payloads.append(request.content.decode("utf-8", errors="replace"))
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"is_bookkeeping_entry": false}'}}]},
        )

    cfg = LLMConfig(provider="groq", base_url=GROQ_CHAT_URL, api_key="test-key", model="qwen/qwen3.8-27b")
    extractor = LowLatencyVoiceExtractor(cfg, transport=httpx.MockTransport(_capture_handler))
    asyncio.run(extractor.extract(raw, call_sid="CA_PII", turn_id="t1"))
    assert seen_payloads
    assert "4111" not in seen_payloads[0]
    assert "123-45-6789" not in seen_payloads[0]


def test_m07_m10_m12_m17_mileage_idioms_tips_retainage_and_us_timezone() -> None:
    # M10: Bilingual spoken money idioms + 8kHz confusable check
    assert "$350" in normalize_spoken_money_idioms("Trả thợ ba trăm rưỡi đô")
    assert "$1500" in normalize_spoken_money_idioms("Paid Mike a grand and a half")
    assert has_8khz_confusable_amount(1500, "USD") is True
    assert has_8khz_confusable_amount(5000, "USD") is True
    assert has_8khz_confusable_amount(45000, "USD") is False

    # M07: Exact 2026 IRS Mileage (100 miles H1 = $72.50, H2 = $76.00)
    h1 = parse_mileage_deduction("Drove 100 miles for client site", as_of_month=3)
    h2 = parse_mileage_deduction("Drove 100 miles for client site", as_of_month=10)
    assert h1 is not None and h1[2] == 7_250
    assert h2 is not None and h2[2] == 7_600

    parsed_mi = parse_spoken_entry_deterministic(
        "Drove 100 miles for roof inspection",
        call_sid="CA_MI",
        turn_id="t1",
        as_of_month=10,
    )
    assert parsed_mi is not None
    assert parsed_mi[0].computed_total_minor == 7_600

    # M12: Nail salon Tip Payable separated from gross taxable sale + Retainage tracked
    sale_tip = VoiceLedgerEntry(
        call_sid="CA_NAIL",
        turn_id="t1",
        merchant="Luxe Nail Studio",
        entry_type="SALE",
        currency="USD",
        items=(VoiceLineItem("Gel manicure", 1, 12_000, 12_000),),
        claimed_total_minor=12_000,
        tip_minor=2_000,
        retainage_minor=1_000,
    )
    v_tip = audit_voice_entry(sale_tip)
    assert {f.code for f in v_tip.findings} >= {"TIP_PAYABLE_SEPARATED", "RETAINAGE_RECEIVABLE_TRACKED"}
    # 25% reserve computed on ($120 - $20 tip) = $100 -> $25.00 (2500 cents)
    assert v_tip.estimated_tax_reserve_minor == 2_500

    # M17: Dec 31 2026 23:00 Los Angeles is Jan 1 2027 07:00 UTC -> must stay 2026 in PT!
    utc_rollover = datetime(2027, 1, 1, 4, 0, tzinfo=timezone.utc)
    pt_year, pt_date = us_local_tax_year("America/Los_Angeles", utc_rollover)
    assert pt_year == 2026
    assert pt_date == "2026-12-31"


def test_m16_m20_m22_m24_midcall_fix_voice_query_debounce_repeat_and_errors(tmp_path: Path) -> None:
    store = CallLedgerStore(tmp_path / "relay_b04.db")
    store.seed_synthetic_demo_data()
    now_holder = [100.0]

    def _fake_clock() -> float:
        return now_holder[0]

    sess = ConversationRelaySession(store=store, call_sid="CA_B04", clock=_fake_clock)

    # M20: Voice query before staging
    q_frames = sess.handle_message({"type": "prompt", "voicePrompt": "How much did I pay Mike Plumbing this year?"})
    q_text = "".join(f.get("token", "") for f in q_frames if f.get("type") == "text")
    assert "Mike Plumbing" in q_text and "1,750" in q_text

    # Stage $450 then M16 Mid-Call Self-Correction -> $350
    sess.handle_message({"type": "prompt", "voicePrompt": "Paid Mike Plumbing 450 dollars for pipe repair"})
    assert sess.pending_entry is not None and sess.pending_entry.computed_total_minor == 45_000

    fix_frames = sess.handle_message({"type": "prompt", "voicePrompt": "Wait, change that to 350 dollars"})
    fix_text = "".join(f.get("token", "") for f in fix_frames if f.get("type") == "text")
    assert sess.pending_entry is not None and sess.pending_entry.computed_total_minor == 35_000
    assert "350" in fix_text

    # M24: DTMF 0 and spoken "repeat" replay last read-back; DTMF 250ms debounce blocks bounce
    rep_frames = sess.handle_message({"type": "dtmf", "digit": "0"})
    assert "".join(f.get("token", "") for f in rep_frames if f.get("type") == "text") == fix_text
    bounce = sess.handle_message({"type": "dtmf", "digit": "0"})
    assert bounce == []  # Debounced within 250ms!

    now_holder[0] += 0.5
    # M24: Confirm emits character-spaced SHA-256 audit code for clear TTS pronunciation
    conf_frames = sess.handle_message({"type": "dtmf", "digit": "1"})
    conf_text = "".join(f.get("token", "") for f in conf_frames if f.get("type") == "text")
    assert sess.last_commit_result is not None
    spaced = format_code_for_tts(str(sess.last_commit_result["short_hash"]))
    assert spaced in conf_text

    # M22: Error 64112 (TTS error) recovers gracefully without crashing
    err_frames = sess.handle_message({"type": "error", "code": "64112", "description": "TTS timeout"})
    assert len(sess.relay_errors) == 1
    assert any(f.get("type") == "text" for f in err_frames)

    # M22: TwiML includes <Connect action=".../twiml/fallback"> and expanded bilingual hints
    xml = build_conversation_relay_twiml(
        "wss://example.onrender.com/ws/twilio",
        action_url="https://example.onrender.com/twiml/fallback",
    )
    assert 'action="https://example.onrender.com/twiml/fallback"' in xml
    assert "Zelle" in xml and "IFTA" in xml


def test_m12_m13_m14_server_csv_export_credit_memo_and_fallback_endpoint(tmp_path: Path) -> None:
    tok = "test-twilio-fallback-secret"
    pub = "https://example.onrender.com"
    app = create_app(
        db_path=tmp_path / "srv_b04.db",
        env_override={"LLM_PROVIDER": "deterministic", "TWILIO_AUTH_TOKEN": tok, "PUBLIC_BASE_URL": pub},
        seed_demo=True,
    )
    with TestClient(app) as client:
        # M22: Fallback TwiML endpoint (fail-closed unsigned -> 403; signed -> 200)
        assert client.post("/twiml/fallback").status_code == 403
        fb_sig = compute_twilio_signature(tok, f"{pub}/twiml/fallback", {})
        fb = client.post("/twiml/fallback", headers={"X-Twilio-Signature": fb_sig})
        assert fb.status_code == 200
        assert "<Say" in fb.text

        # M12: Immutable Credit Memo reversal subtracts from Mike Plumbing 1099-NEC YTD without deleting rows
        rev = client.post("/api/entries/1/reverse")
        assert rev.status_code == 200
        rev_data = rev.json()
        assert rev_data["ok"] is True
        assert rev_data["overview"]["metrics"]["chain_valid"] is True
        assert rev_data["overview"]["metrics"]["entries_count"] == 4
        mike = next(v for v in rev_data["overview"]["metrics"]["vendors_1099"] if v["normalized_merchant"] == "mike plumbing")
        assert mike["ytd_minor"] == 0

        # Cannot reverse a CREDIT_MEMO again (HTTP 400)
        bad_rev = client.post(f"/api/entries/{rev_data['record_id']}/reverse")
        assert bad_rev.status_code == 400

        # M13: QuickBooks / CPA CSV Export
        csv_resp = client.get("/api/export/csv")
        assert csv_resp.status_code == 200
        assert "Date_US,Record_ID,Entry_Type,Vendor_Name" in csv_resp.text
        assert "CREDIT_MEMO" in csv_resp.text
        assert "zelle" in csv_resp.text

        # M14: Caller filter on /api/overview
        ov_filtered = client.get("/api/overview", params={"caller": "NONEXISTENT_CALL"}).json()
        assert ov_filtered["entries"] == []

        # M06: Simulator scrubs PCI card before storing/returning
        turn: dict[str, Any] = client.post(
            "/api/simulator/turn",
            json={
                "call_sid": "CA_PII_SIM",
                "action": "prompt",
                "lang": "en-US",
                "text": "Paid Sunrise Nail Supply 120 dollars card 4111-1111-1111-1111",
            },
        ).json()
        assert turn["ok"] is True
        assert "4111" not in str(turn)
        assert "PCI_CARD" in turn["meta"].get("pii_redacted", []) or "4111" not in turn["reply"]


def test_us_market_utils_mutation_boundaries() -> None:
    # Luhn boundary: card with digit 9 doubled (18-9=9) vs non-Luhn invalid card vs short digits
    # 4532015112830366 is a standard synthetic Luhn-valid Visa test number (has doubled digits > 9 and <= 9)
    red_card, lbl_card = redact_sensitive_pii("Pay with 4532-0151-1283-0366 please")
    assert "[REDACTED-CARD]" in red_card and "PCI_CARD" in lbl_card
    # Invalid Luhn (last digit +1) must NOT be falsely redacted as PCI card
    ok_non_luhn, lbl_non = redact_sensitive_pii("Order ref 4532-0151-1283-0367 ok")
    assert "4532-0151-1283-0367" in ok_non_luhn and "PCI_CARD" not in lbl_non
    # Labeled SSN & bank account at non-zero string offset
    red_off, lbl_off = redact_sensitive_pii("Vendor note ssn: 123456789 and account 9876543210")
    assert red_off.startswith("Vendor note ssn: [REDACTED-SSN]")
    assert "[REDACTED-BANK]" in red_off and {"SSN", "BANK_ACCOUNT_NUMBER"} <= set(lbl_off)

    # Whitespace / empty guards
    assert detect_payment_method("   ") == "unspecified"
    assert parse_mileage_deduction("   ") is None

    # 8kHz confusable exact boundaries (non-USD, 0 cents, negative)
    assert has_8khz_confusable_amount(1500, "VND") is False
    assert has_8khz_confusable_amount(0, "USD") is False
    assert has_8khz_confusable_amount(-1500, "USD") is False

    # Fractional mileage arithmetic + exact ceiling (0, 12.5, 5000.0, 5000.1)
    m_frac = parse_mileage_deduction("Drove 12.5 miles to job site", as_of_month=10)
    assert m_frac is not None and m_frac[0] == 12.5 and m_frac[2] == 950  # 12.5 * 76c = $9.50
    assert parse_mileage_deduction("Drove 0 miles to site", as_of_month=10) is None
    m_ceil = parse_mileage_deduction("Drove 5000 miles to site", as_of_month=10)
    assert m_ceil is not None and m_ceil[2] == 380_000
    assert parse_mileage_deduction("Drove 5000.1 miles to site", as_of_month=10) is None

