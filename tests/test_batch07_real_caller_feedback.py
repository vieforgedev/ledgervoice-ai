"""BATCH_07 Regression Tests: Real U.S. Caller Feedback Hardening (r/twilio live call).

Locks all 4 real-human telephony fixes surfaced from a 223-second live U.S. test call:
  1. Twilio ConversationRelay `last: false` prompt chunk coalescing + no instant "Checking." spam
  2. Short turn-coalesce grace window merging mid-sentence human pauses cleanly
  3. Per-call duplicate staging guard (with in-place payment-rail upgrade & explicit-repeat escape)
  4. Natural conversational read-back listing recorded expenses + Big-Box Retail C-Corp 1099-NEC exemption
"""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from product.core.call_session import CallLedgerStore
from product.core.us_market_utils import is_1099_nec_exempt_retail_vendor
from product.voice.relay_protocol import ConversationRelaySession
from product.voice.server import create_app


def _drain_text_turn(ws: object) -> list[dict[str, object]]:
    frames: list[dict[str, object]] = []
    for _ in range(40):
        frame = ws.receive_json()  # type: ignore[attr-defined]
        frames.append(frame)
        if frame.get("type") == "text" and frame.get("last") is True:
            break
    return frames


def test_ws_twilio_coalesces_last_false_chunks_without_checking_spam(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "b07_ws.db",
        env_override={"LLM_PROVIDER": "deterministic", "PUBLIC_BASE_URL": "https://example.onrender.com"},
        seed_demo=False,
    )
    with TestClient(app) as client, client.websocket_connect("/ws/twilio") as ws:
        ws.send_json({"type": "setup", "callSid": "CA_B07_CHUNKS", "from": "+14155550199"})
        # Send two partial chunks with last=False, then final chunk with last=True
        ws.send_json({"type": "prompt", "voicePrompt": "Paid Minh Nail Tech", "last": False})
        ws.send_json({"type": "prompt", "voicePrompt": "350 dollars", "last": False})
        ws.send_json({"type": "prompt", "voicePrompt": "by Zelle", "last": True})

        frames = _drain_text_turn(ws)
        spoken = "".join(str(f.get("token", "")) for f in frames if f.get("type") == "text")
        assert "Checking." not in spoken
        assert "Minh Nail Tech" in spoken
        assert "350 dollars" in spoken
        assert "Let me see if I got" in spoken


def test_ws_twilio_coalesce_window_merges_mid_sentence_breath(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "b07_breath.db",
        env_override={
            "LLM_PROVIDER": "deterministic",
            "LEDGERVOICE_PROMPT_COALESCE_MS": "120",
            "PUBLIC_BASE_URL": "https://example.onrender.com",
        },
        seed_demo=False,
    )
    with TestClient(app) as client, client.websocket_connect("/ws/twilio") as ws:
        ws.send_json({"type": "setup", "callSid": "CA_B07_BREATH", "from": "+14155550188"})
        ws.send_json({"type": "prompt", "voicePrompt": "Paid Apex Drywall", "last": True})
        time.sleep(0.03)
        ws.send_json({"type": "prompt", "voicePrompt": "400 dollars by Zelle", "last": True})

        frames = _drain_text_turn(ws)
        spoken = "".join(str(f.get("token", "")) for f in frames if f.get("type") == "text")
        assert "Apex Drywall" in spoken
        assert "400 dollars" in spoken


def test_pending_queue_deduplicates_repeated_items_and_allows_explicit_repeat(tmp_path: Path) -> None:
    store = CallLedgerStore(tmp_path / "b07_dedupe.db")
    sess = ConversationRelaySession(store=store)
    sess.handle_message({"type": "setup", "callSid": "CA_B07_DUP"})

    # 1. Stage initial item without payment method
    sess.handle_message({"type": "prompt", "voicePrompt": "Paid Minh Nail Tech 350 dollars"})
    assert len(sess.pending_queue) == 1
    assert sess.pending_queue[0][0].payment_method == "unspecified"

    # 2. Repeat exact same item -> skipped cleanly (no duplicate!)
    dup_frames = sess.handle_message({"type": "prompt", "voicePrompt": "Paid Minh Nail Tech 350 dollars"})
    dup_txt = "".join(str(f.get("token", "")) for f in dup_frames if f.get("type") == "text")
    assert len(sess.pending_queue) == 1
    assert "duplicate" in dup_txt.lower()

    # 3. Repeat with added payment method -> updates existing item in-place without duplicating
    upd_frames = sess.handle_message({"type": "prompt", "voicePrompt": "Paid Minh Nail Tech 350 dollars by Zelle"})
    upd_txt = "".join(str(f.get("token", "")) for f in upd_frames if f.get("type") == "text")
    assert len(sess.pending_queue) == 1
    assert sess.pending_queue[0][0].payment_method == "zelle"
    assert "updated" in upd_txt.lower()

    # 4. Explicit "another" allows a genuine second identical payout
    sess.handle_message({"type": "prompt", "voicePrompt": "Paid another 350 dollars to Minh Nail Tech by Zelle"})
    assert len(sess.pending_queue) == 2


def test_natural_batch_readback_and_big_box_retail_1099_exemption(tmp_path: Path) -> None:
    assert is_1099_nec_exempt_retail_vendor("Home Depot") is True
    assert is_1099_nec_exempt_retail_vendor("Home Depot #104") is True
    assert is_1099_nec_exempt_retail_vendor("Shell") is True
    assert is_1099_nec_exempt_retail_vendor("Apex Drywall") is False
    assert is_1099_nec_exempt_retail_vendor("Mike Plumbing") is False

    app = create_app(
        db_path=tmp_path / "b07_retail.db",
        env_override={"LLM_PROVIDER": "deterministic", "PUBLIC_BASE_URL": "https://example.onrender.com"},
        seed_demo=False,
    )
    with TestClient(app) as client:
        t1 = client.post(
            "/api/simulator/turn",
            json={
                "call_sid": "CA_B07_RETAIL",
                "action": "prompt",
                "text": "Paid Apex Drywall 400 dollars by Zelle and bought 85 dollars paint at Home Depot",
            },
        ).json()
        assert t1["session"]["pending_count"] == 2
        reply = t1["reply"]
        assert "Let me see if I got this right" in reply
        assert "Apex Drywall" in reply
        assert "Home Depot" in reply
        assert "485 dollars" in reply

        # Confirm both items via DTMF 1
        client.post(
            "/api/simulator/turn",
            json={"call_sid": "CA_B07_RETAIL", "action": "dtmf", "digit": "1"},
        )
        ov = client.get("/api/overview").json()
        vendors_1099 = {v["normalized_merchant"] for v in ov["metrics"]["vendors_1099"]}
        assert "apex drywall" in vendors_1099
        assert "home depot" not in vendors_1099
        hd_row = next(e for e in ov["entries"] if "home depot" in e["normalized_merchant"])
        assert hd_row["irs_1099_eligible"] is False
