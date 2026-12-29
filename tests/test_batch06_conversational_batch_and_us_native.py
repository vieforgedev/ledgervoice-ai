"""BATCH_06 Regression Tests: Multi-Item Voice Batching, Natural Turn-Taking & U.S. Native Hardening.

Locks all fixes from the 7-round saturated U.S. market audit & live call UX diagnosis:
  - Multi-item pending queue across 5 consecutive turns (zero silent overwrite!)
  - Multi-item single-breath extraction (5 items in 1 utterance -> all 5 staged & locked atomically)
  - Selective single-item removal (voice & REST), mid-call payment rail switch, voice Undo (Credit Memo)
  - Natural conversational intents: Help/Greeting, Multi-turn vendor slot filling, Goodbye + {"type":"end"}
  - Per-vendor Form W-9 SQLite persistence (voice set/query + REST toggle)
  - U.S. native "four fifty" disambiguation ($4.50 coffee vs $450 contractor vs 4:50 PM time)
  - Personal commingling Schedule C audit flag, Quarterly 25% tax reserve query, Trade materials & Job Costing
  - Twilio ConversationRelay production locks: welcomeGreetingInterruptible="any",
    preemptible streaming ack, non-interruptible BEC & commit frames, and /twiml/fallback?stage=retry failover
"""

from __future__ import annotations

import asyncio
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from product.core.call_session import CallLedgerStore
from product.core.models import VoiceLedgerEntry, VoiceLineItem
from product.core.twilio_security import compute_twilio_signature
from product.core.us_audit_rules import (
    USContext,
    audit_voice_entry,
    classify_schedule_c,
    parse_spoken_entries_deterministic,
    parse_spoken_entry_deterministic,
)
from product.core.us_market_utils import normalize_spoken_money_idioms
from product.voice.llm_adapter import GROQ_CHAT_URL, LLMConfig, LowLatencyVoiceExtractor
from product.voice.relay_protocol import ConversationRelaySession, build_conversation_relay_twiml
from product.voice.server import create_app


def test_five_items_across_five_turns_never_overwrite_and_lock_atomically(tmp_path: Path) -> None:
    store = CallLedgerStore(tmp_path / "batch5.db")
    sess = ConversationRelaySession(store=store, call_sid="CA_BATCH5")

    utterances = [
        "Paid Mike Plumbing 250 dollars by Zelle",
        "Bought 120 dollars copper fittings at Home Depot",
        "Paid Ace Hardware 85 dollars for drywall screws",
        "Spent 65 dollars on diesel fuel at Pilot",
        "Paid Minh Nail Tech 350 dollars by check",
    ]
    for idx, text in enumerate(utterances, start=1):
        frames = sess.handle_message({"type": "prompt", "turnId": f"t-{idx}", "voicePrompt": text, "lang": "en-US"})
        spoken = "".join(f.get("token", "") for f in frames if f.get("type") == "text")
        assert len(sess.pending_queue) == idx
        if idx >= 2:
            assert f"{idx} items queued" in spoken

    snap = sess.snapshot()
    assert snap["pending_count"] == 5
    assert snap["pending_total_minor"] == 87_000  # $250 + $120 + $85 + $65 + $350 = $870.00
    assert len(snap["pending_items"]) == 5

    # Remove only item #5 by voice -> 4 remain untouched!
    rm_frames = sess.handle_message({"type": "prompt", "voicePrompt": "Remove the last item", "lang": "en-US"})
    assert "4 items remaining" in "".join(f.get("token", "") for f in rm_frames if f.get("type") == "text")
    assert len(sess.pending_queue) == 4

    # Add item #5 back and lock ALL 5 atomically via DTMF 1
    sess.handle_message({"type": "prompt", "turnId": "t-6", "voicePrompt": "Paid Minh Nail Tech 350 dollars by check"})
    assert len(sess.pending_queue) == 5

    conf_frames = sess.handle_message({"type": "dtmf", "digit": "1"})
    conf_text = "".join(f.get("token", "") for f in conf_frames if f.get("type") == "text")
    assert "all 5 entries" in conf_text
    assert "870 dollars" in conf_text
    assert store.count_entries() == 5
    assert len(sess.pending_queue) == 0
    ok_chain, rows = store.verify_hash_chain()
    assert ok_chain is True and rows == 5


def test_five_items_in_single_breath_deterministic_and_llm_entries_array(tmp_path: Path) -> None:
    single_breath = (
        "Paid Mike Plumbing 250 dollars, bought 120 dollars copper pipe at Home Depot, "
        "paid Ace Hardware 85 dollars, spent 65 dollars on fuel, and paid Minh Nail Tech 350 dollars by Zelle"
    )
    parsed = parse_spoken_entries_deterministic(single_breath, call_sid="CA_1BREATH", turn_id="t1")
    assert len(parsed) == 5
    assert sum(e.computed_total_minor for e, _ in parsed) == 87_000

    # LLM extractor also parses multi-entry {"entries": [...]} cleanly while preserving raw "four fifty"
    captured_prompt: list[str] = []

    async def multi_handler(request: httpx.Request) -> httpx.Response:
        captured_prompt.append(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "is_bookkeeping_entry": True,
                                    "entries": [
                                        {
                                            "merchant": "Starbucks",
                                            "entry_type": "EXPENSE",
                                            "currency": "USD",
                                            "claimed_total_minor": 450,
                                            "items": [{"description": "Coffee", "quantity": 1, "unit_price_minor": 450}],
                                        },
                                        {
                                            "merchant": "Mike Plumbing",
                                            "entry_type": "EXPENSE",
                                            "currency": "USD",
                                            "is_subcontractor_payout": True,
                                            "claimed_total_minor": 45_000,
                                            "items": [{"description": "Pipe repair", "quantity": 1, "unit_price_minor": 45_000}],
                                        },
                                    ],
                                }
                            )
                        }
                    }
                ]
            },
        )

    cfg = LLMConfig(provider="groq", base_url=GROQ_CHAT_URL, api_key="test-key", model="qwen/qwen3.8-27b")
    ext = LowLatencyVoiceExtractor(cfg, transport=httpx.MockTransport(multi_handler))
    res = asyncio.run(
        ext.extract(
            "Bought coffee at Starbucks for four fifty and paid Mike Plumbing 450 dollars",
            call_sid="CA_MULTI_LLM",
            turn_id="t1",
        )
    )
    assert len(res.all_parsed) == 2
    assert res.all_parsed[0][0].computed_total_minor == 450
    assert res.all_parsed[1][0].computed_total_minor == 45_000
    # Verify raw "four fifty" was NOT pre-mangled into "$450" before reaching the LLM (U16)
    assert "four fifty" in captured_prompt[0]


def test_us_native_four_fifty_personal_commingling_materials_and_job_costing() -> None:
    # U16: "four fifty" context disambiguation in offline parser
    assert "$4.50" in normalize_spoken_money_idioms("Bought coffee at Starbucks for four fifty")
    assert "$450" in normalize_spoken_money_idioms("Paid Mike Plumbing four fifty dollars")
    time_norm = normalize_spoken_money_idioms("At four fifty pm paid Mike 200 dollars")
    assert "four fifty pm" in time_norm.lower() and "$450" not in time_norm

    # U11: Trade materials Schedule C & Job Costing tag
    assert classify_schedule_c("Bought copper fittings from Ace Hardware") == "Supplies & Materials (Line 22)"
    assert classify_schedule_c("Home Depot drywall and pvc pipes") == "Supplies & Materials (Line 22)"
    job_parsed = parse_spoken_entry_deterministic(
        "Bought 320 dollars lumber at Home Depot for project Smith Kitchen Remodel",
        call_sid="CA_JOB",
        turn_id="t1",
    )
    assert job_parsed is not None
    assert job_parsed[0].business_purpose == "Job: Smith Kitchen Remodel"

    # U10: Personal commingling Schedule C audit red flag
    pers_entry = VoiceLedgerEntry(
        call_sid="CA_PERS",
        turn_id="t1",
        merchant="Whole Foods",
        entry_type="EXPENSE",
        currency="USD",
        items=(VoiceLineItem("Family groceries", 1, 18_000, 18_000),),
        claimed_total_minor=18_000,
        notes="Personal expense groceries for home",
    )
    v_pers = audit_voice_entry(pers_entry, USContext(raw_transcript="Personal expense groceries for home"))
    assert v_pers.verdict == "FLAG_FOR_REVIEW"
    assert any(f.code == "PERSONAL_COMMINGLING_REVIEW" for f in v_pers.findings)


def test_natural_conversation_help_multiturn_slot_payment_fix_w9_undo_tax_and_goodbye_end(tmp_path: Path) -> None:
    store = CallLedgerStore(tmp_path / "conv.db")
    store.seed_synthetic_demo_data()
    sess = ConversationRelaySession(store=store, call_sid="CA_CONV_01")

    # 1. Friendly Help / Greeting (U04)
    help_frames = sess.handle_message({"type": "prompt", "voicePrompt": "Hi, what can you do?"})
    help_txt = "".join(f.get("token", "") for f in help_frames if f.get("type") == "text")
    assert "1099" in help_txt and "press 1" in help_txt.lower()

    # 2. Multi-turn slot filling: vendor first, then amount in turn 2 (U09)
    slot1 = sess.handle_message({"type": "prompt", "voicePrompt": "I paid Mike Plumbing yesterday"})
    assert "Mike Plumbing" in "".join(f.get("token", "") for f in slot1 if f.get("type") == "text")
    assert sess.pending_partial is not None and sess.pending_partial["merchant"] == "Mike Plumbing"

    slot2 = sess.handle_message({"type": "prompt", "voicePrompt": "450 dollars by Zelle"})
    assert len(sess.pending_queue) == 1
    assert sess.pending_entry is not None
    assert sess.pending_entry.merchant == "Mike Plumbing"
    assert sess.pending_entry.computed_total_minor == 45_000
    assert sess.pending_entry.payment_method == "zelle"
    assert "W-9" in "".join(f.get("token", "") for f in slot2 if f.get("type") == "text")

    # 3. Mid-call payment method correction: switch Zelle -> Credit Card clears 1099-NEC alert (U09)
    pm_frames = sess.handle_message({"type": "prompt", "voicePrompt": "Actually paid that by credit card"})
    assert sess.pending_entry is not None and sess.pending_entry.payment_method == "credit_card"
    assert "1099-K" in "".join(f.get("token", "") for f in pm_frames if f.get("type") == "text")

    # 4. Saying goodbye while draft unsaved warns caller instead of losing draft!
    bye_warn = sess.handle_message({"type": "prompt", "voicePrompt": "Thanks, goodbye"})
    assert not any(f.get("type") == "end" for f in bye_warn)
    assert "unsaved" in "".join(f.get("token", "") for f in bye_warn if f.get("type") == "text").lower()

    # Confirm draft -> then voice Undo appends immutable Credit Memo (U09)
    sess.handle_message({"type": "dtmf", "digit": "1"})
    assert store.count_entries() == 4
    undo_frames = sess.handle_message({"type": "prompt", "voicePrompt": "Undo my last entry"})
    assert "Credit Memo" in "".join(f.get("token", "") for f in undo_frames if f.get("type") == "text")
    assert store.count_entries() == 5

    # 5. Per-vendor W-9 set & query by voice (U08)
    w9_q0 = sess.handle_message({"type": "prompt", "voicePrompt": "Do we have a W-9 for Mike Plumbing?"})
    assert "No Form W-9" in "".join(f.get("token", "") for f in w9_q0 if f.get("type") == "text")

    w9_set = sess.handle_message({"type": "prompt", "voicePrompt": "Got W-9 from Mike Plumbing"})
    assert "Marked Form W-9 on file" in "".join(f.get("token", "") for f in w9_set if f.get("type") == "text")
    assert store.get_vendor_w9_status("Mike's Plumbing LLC") is True

    w9_q1 = sess.handle_message({"type": "prompt", "voicePrompt": "Do we have a W-9 for Mike Plumbing?"})
    assert "Yes, Form W-9 is on file" in "".join(f.get("token", "") for f in w9_q1 if f.get("type") == "text")

    # 6. Quarterly 25% estimated tax reserve voice query (U12)
    tax_frames = sess.handle_message({"type": "prompt", "voicePrompt": "How much should I set aside for quarterly taxes?"})
    tax_txt = "".join(f.get("token", "") for f in tax_frames if f.get("type") == "text")
    assert "320 dollars" in tax_txt  # 25% of $1,280 demo sales

    # 7. Clean Goodbye teardown emits {"type": "end"} frame (U06)
    bye_done = sess.handle_message({"type": "prompt", "voicePrompt": "Thanks, goodbye!"})
    assert any(f.get("type") == "end" for f in bye_done)
    assert "Locked 1 entry" in "".join(f.get("token", "") for f in bye_done if f.get("type") == "text")


def test_twilio_production_flags_fallback_retry_and_web_batch_w9_endpoints(tmp_path: Path) -> None:
    # TwiML includes welcomeGreetingInterruptible="any" (fast barge-in) and Spanish hint (U05/U13)
    twiml = build_conversation_relay_twiml("wss://example.onrender.com/ws/twilio")
    root = ET.fromstring(twiml)  # noqa: S314
    relay = root.find("./Connect/ConversationRelay")
    assert relay is not None
    assert relay.attrib["welcomeGreetingInterruptible"] == "any"
    assert "4 for Spanish" in relay.attrib["welcomeGreeting"]

    tok = "b06-twilio-secret-token"
    pub = "https://example.onrender.com"
    app = create_app(
        db_path=tmp_path / "b06_srv.db",
        env_override={"LLM_PROVIDER": "deterministic", "PUBLIC_BASE_URL": pub, "TWILIO_AUTH_TOKEN": tok},
        seed_demo=True,
    )
    with TestClient(app) as client:
        # Provider failover on /twiml/fallback?stage=retry -> secondary ConversationRelay (Google STT / Amazon Polly)
        retry_sig = compute_twilio_signature(tok, f"{pub}/twiml/fallback?stage=retry", {})
        fb_retry = client.post(
            "/twiml/fallback",
            params={"stage": "retry"},
            headers={"X-Twilio-Signature": retry_sig},
        )
        assert fb_retry.status_code == 200
        assert "<ConversationRelay" in fb_retry.text
        assert 'transcriptionProvider="google"' in fb_retry.text
        assert 'ttsProvider="amazon"' in fb_retry.text
        assert "?wst=" in fb_retry.text

        # Terminal /twiml/fallback -> clean <Say>
        term_sig = compute_twilio_signature(tok, f"{pub}/twiml/fallback", {})
        fb_term = client.post("/twiml/fallback", headers={"X-Twilio-Signature": term_sig})
        assert fb_term.status_code == 200
        assert "<Say" in fb_term.text

        # BEC alert emits non-interruptible text frames (U05)
        bec_resp = client.post(
            "/api/simulator/turn",
            json={
                "call_sid": "CA_BEC_U05",
                "action": "prompt",
                "lang": "en-US",
                "text": "Urgent wire transfer to new bank account for 500 dollars",
            },
        ).json()
        assert bec_resp["frames"]
        assert all(f.get("interruptible") is False for f in bec_resp["frames"] if f.get("type") == "text")

        # Multi-item batch via /api/simulator/turn + selective web remove + confirm all
        client.post(
            "/api/simulator/turn",
            json={"call_sid": "CA_WEB_B6", "action": "prompt", "text": "Paid Mike Plumbing 300 dollars"},
        )
        t2 = client.post(
            "/api/simulator/turn",
            json={"call_sid": "CA_WEB_B6", "action": "prompt", "text": "Bought 100 dollars paint at Home Depot"},
        ).json()
        assert t2["session"]["pending_count"] == 2
        assert t2["session"]["pending_total_minor"] == 40_000

        rm = client.post("/api/sessions/CA_WEB_B6/pending/0/remove").json()
        assert rm["ok"] is True and rm["remaining"] == 1

        # 1-tap W-9 toggle endpoint updates vendor status cleanly
        w9_resp = client.post("/api/vendors/w9", json={"merchant": "Mike Plumbing", "has_w9": True}).json()
        assert w9_resp["ok"] is True
        mike_v = next(
            v for v in w9_resp["overview"]["metrics"]["vendors_1099"] if v["normalized_merchant"] == "mike plumbing"
        )
        assert mike_v["has_w9"] is True


def test_live_call_hardening_nova3_general_echo_filter_and_clean_goodbye_hangup(tmp_path: Path) -> None:
    # 1. TwiML uses exact Twilio Deepgram ID "nova-3-general" (prevents Error 64101) + echoPromptFiltering="true"
    twiml = build_conversation_relay_twiml("wss://example.onrender.com/ws/twilio")
    root = ET.fromstring(twiml)  # noqa: S314
    relay = root.find("./Connect/ConversationRelay")
    assert relay is not None
    assert relay.attrib["echoPromptFiltering"] == "true"
    langs = {el.attrib["code"]: el.attrib for el in relay.findall("Language")}
    assert langs["en-US"]["speechModel"] == "nova-3-general"
    assert langs["es-US"]["speechModel"] == "nova-3-general"
    assert langs["vi-VN"]["speechModel"] == "nova-3-general"

    tok = "live-harden-twilio-secret"
    pub = "https://example.onrender.com"
    app = create_app(
        db_path=tmp_path / "live_harden.db",
        env_override={"LLM_PROVIDER": "deterministic", "PUBLIC_BASE_URL": pub, "TWILIO_AUTH_TOKEN": tok},
        seed_demo=True,
    )
    with TestClient(app) as client:
        # 2. Clean goodbye or normal hangup on /twiml/fallback?stage=retry MUST return <Hangup/> (never reconnect!)
        bye_data = {"SessionStatus": "ended", "HandoffData": "goodbye:locked=2"}
        bye_sig = compute_twilio_signature(tok, f"{pub}/twiml/fallback?stage=retry", bye_data)
        clean_bye = client.post(
            "/twiml/fallback",
            params={"stage": "retry"},
            data=bye_data,
            headers={"X-Twilio-Signature": bye_sig},
        )
        assert clean_bye.status_code == 200
        assert "<Hangup" in clean_bye.text
        assert "<ConversationRelay" not in clean_bye.text

        comp_data = {"SessionStatus": "completed", "CallStatus": "completed"}
        comp_sig = compute_twilio_signature(tok, f"{pub}/twiml/fallback?stage=retry", comp_data)
        clean_completed = client.post(
            "/twiml/fallback",
            params={"stage": "retry"},
            data=comp_data,
            headers={"X-Twilio-Signature": comp_sig},
        )
        assert clean_completed.status_code == 200
        assert "<Hangup" in clean_completed.text

        # 3. Real Twilio provider error (ErrorCode=64101) DOES fail over to backup Google STT + Amazon Polly with echo filter
        err_data = {"SessionStatus": "failed", "ErrorCode": "64101"}
        err_sig = compute_twilio_signature(tok, f"{pub}/twiml/fallback?stage=retry", err_data)
        err_failover = client.post(
            "/twiml/fallback",
            params={"stage": "retry"},
            data=err_data,
            headers={"X-Twilio-Signature": err_sig},
        )
        assert err_failover.status_code == 200
        assert "<ConversationRelay" in err_failover.text
        assert 'echoPromptFiltering="true"' in err_failover.text
        assert 'transcriptionProvider="google"' in err_failover.text

        # 4. Dashboard HTML exposes New Call reset button cleanly
        home_html = client.get("/").text
        assert 'id="reset-session-btn"' in home_html


def test_llm_adapter_reserves_1024_tokens_for_multi_item_batches() -> None:
    captured: list[dict[str, object]] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append(body)
        if "generationConfig" in body:
            reply = {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "entries": [
                                                {
                                                    "entry_type": "EXPENSE",
                                                    "merchant": "Minh Nail Tech",
                                                    "claimed_total_minor": 35000,
                                                    "currency": "USD",
                                                    "payment_method": "zelle",
                                                    "description": "Paid Minh $350 by Zelle",
                                                }
                                            ]
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ]
            }
            return httpx.Response(200, json=reply)
        reply = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "entries": [
                                    {
                                        "entry_type": "EXPENSE",
                                        "merchant": "Home Depot",
                                        "claimed_total_minor": 12000,
                                        "currency": "USD",
                                        "payment_method": "card",
                                        "description": "Bought $120 supplies at Home Depot",
                                    }
                                ]
                            }
                        )
                    }
                }
            ]
        }
        return httpx.Response(200, json=reply)

    transport = httpx.MockTransport(_mock_handler)
    gemini_ext = LowLatencyVoiceExtractor(
        LLMConfig(
            provider="gemini",
            api_key="test-key-synthetic",
            model="gemini-3.1-flash-lite-preview",
            base_url="https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite-preview:generateContent",
            thinking_budget=0,
        ),
        transport=transport,
    )
    groq_ext = LowLatencyVoiceExtractor(
        LLMConfig(
            provider="groq",
            api_key="test-key-synthetic",
            model="qwen/qwen3.8-27b",
            base_url=GROQ_CHAT_URL,
        ),
        transport=transport,
    )

    async def _run() -> None:
        r1 = await gemini_ext.extract("Paid Minh 350 by Zelle", call_sid="CA_TEST_1024", turn_id="t1", active_lang="en-US")
        r2 = await groq_ext.extract("Bought 120 at Home Depot", call_sid="CA_TEST_1024", turn_id="t2", active_lang="en-US")
        assert r1.source == "llm:gemini"
        assert r2.source == "llm:groq"

    asyncio.run(_run())
    assert len(captured) == 2
    gen_cfg = captured[0]["generationConfig"]
    assert isinstance(gen_cfg, dict) and int(gen_cfg["maxOutputTokens"]) >= 1024
    assert int(captured[1]["max_tokens"]) >= 1024  # type: ignore[arg-type]


