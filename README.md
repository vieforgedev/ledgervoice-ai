# LedgerVoice AI — Zero-Trust Voice Bookkeeping & IRS 1099-NEC Guard

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

> **Live Demo Hotline (Twilio Pay-As-You-Go · U.S. Toll-Free `+1`):** **`+1 (877) 813-1440`** (`Voice enabled`, `POST https://ledgervoice-ai.onrender.com/twiml`)  
> **Live Web Companion Card:** Open **`https://ledgervoice-ai.onrender.com`** (or append `?call_sid=<CallSid>` / 6-character session code to pin a live call and receive instant SHA-256 verification cards without A2P 10DLC SMS delays).

**Built for Twilio Voice AI Hackathon (Track 1: The Voice AI Agent).**

LedgerVoice AI is an owner-facing, real-time phone bookkeeping, invoice fraud-audit, and **OBBBA Form `1099-NEC` (`2026: $2,000` · `2027: $2,100`)** guard hotline powered by **Twilio ConversationRelay**. Hands-busy U.S. contractors, truckers, and multilingual shop owners call their trusted `+1` number (in **English `en-US`**, **Spanish `es-US`**, or dedicated **Vietnamese `vi-VN`**), speak bills or sales naturally, receive instant deterministic integer-money auditing + aviation-style **ATC Read-Back & DTMF (`Press 1`) confirmation**, and see every entry lock live on an **OLED Dark Web Companion Card & SHA-256 Ledger** with optional verified Toll-Free SMS audit receipts.

## Repository Layout (Strict `factory/` vs. `product/` Separation)
- `product/core/`: **100% Python stdlib** financial, security, SQLite WAL idempotency, SHA-256 hash chain, and multi-year IRS `1099-NEC` / BEC fraud rules (zero external runtime dependencies).
- `product/voice/`: Twilio ConversationRelay protocol state machine (`relay_protocol.py`), zero-trust low-latency LLM extraction adapter (`llm_adapter.py`: **Gemini 3.1 Flash Lite** with `thinking_budget=0` primary -> automatic failover to **Groq Qwen3.8 27B** on timeout `> 1.5s` or HTTP `429/5xx` -> deterministic offline parser), Twilio REST SMS receipt client (`sms_receipt.py`), and FastAPI WebSocket server (`server.py`).
- `web/`: Live OLED Dark Web Companion Card & interactive trilingual browser call simulator (zero inline scripts/styles, strict CSP, DOM built with `textContent`, responsive `390px` mobile & `1440px` desktop).
- `factory/` & `factory_kit/`: 2-Tier Software Factory control artifacts (`SPEC_1_PAGE.md`, `feature_list.json` v2.0, `PROOF_30S_LATEST.md`) and MIT-clean 6-block gate kit.
- `render.yaml` & `requirements.txt`: Render HTTPS deployment blueprint (`free` plan for development; switch to `starter` during the judging window, with **no Persistent Disk** so zero-downtime deploy & auto-rollback stay active via `/health`).

## 5 Zero-Trust Engineering Locks
1. **Exact Integer Money Math (`int`):** USD cents / VND dong only — LLM never controls arithmetic, audit verdicts, or `DTMF 1` confirmation.
2. **Call Idempotency (`CallSid + turn_id`):** SQLite WAL + sequential `SHA-256` hash chain prevents duplicates on dropped calls and detects silent DB tampering.
3. **Fail-Closed Twilio Webhook Security:** Strict `X-Twilio-Signature` HMAC-SHA1 check on `POST /twiml` returns HTTP `403` whenever secret or header is empty, plus a `64 KB` payload cap.
4. **Hardened Multilingual ConversationRelay & Barge-In:** `applicationReconnect="true"`, RFC 6455 WebSocket ping every `25s`, `interruptSensitivity="low"`, `ignoreBackchannel="true"`, `dtmfDetection="true"`, LLM history truncation by `utteranceUntilInterrupt`, Markdown/JSON stripping before TTS, and dedicated `<Language code="vi-VN">` using **Google TTS WaveNet / Chirp 3 HD** or **ElevenLabs Flash v2.5** (Multilingual v2 is blocked).
5. **100% Synthetic Demo Data & MIT Clean-Room Firewall:** Zero private credentials, emails, local paths, or real customer data.

> **IRS Compliance Note:** All taxable income must still be reported to the IRS even when annual payments fall below the Form `1099-NEC` reporting threshold (`$2,000` for tax year `2026`, `$2,100` for tax year `2027`).

## Run Locally
```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
copy .env.example .env
.venv/Scripts/python -m uvicorn product.voice.server:app --host 127.0.0.1 --port 8080 --ws-ping-interval 25 --ws-ping-timeout 20
```
Open `http://127.0.0.1:8080` to use the Live Web Companion Card, 1099-NEC tracker, and trilingual browser call simulator (works immediately even with zero API keys).

## Connect Real Twilio `+1` Voice Hotline (Render HTTPS)
1. Deploy via `render.yaml` (`plan: free` while developing; switch to `plan: starter` during the judging window — do **not** attach a Persistent Disk and do **not** rely on Free + external ping bots during judging).
2. Set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER` (verified Toll-Free `+1 888/877` on a Pay-As-You-Go account), `PUBLIC_BASE_URL` (e.g., `https://your-service.onrender.com`), `GEMINI_API_KEY`, and `GROQ_API_KEY`.
3. In Twilio Console -> Active Numbers -> your `+1` Toll-Free number -> **Voice Configuration** -> *A call comes in* -> **Webhook (`HTTP POST`)**: `https://your-service.onrender.com/twiml`.

## Full Quality Gate Verification
```bash
python scripts/pre_push_check.py
```

## License
Released under the [MIT License](./LICENSE).
