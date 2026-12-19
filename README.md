# LedgerVoice AI — Zero-Trust Voice Bookkeeping & IRS 1099-NEC Guard

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

> **Live Demo Hotline (Twilio Pay-As-You-Go · U.S. Toll-Free `+1`):** **`+1 (877) 813-1440`** (`Voice enabled`, `POST https://ledgervoice-ai.onrender.com/twiml`)  
> **Live Web Companion Card (`EN | VI | ES`):** Open **`https://ledgervoice-ai.onrender.com`** (append `?call_sid=<CallSid>` or 6-character session code to pin a live phone call, or use the built-in continuous hands-free mic & trilingual simulator).

**Built for Twilio Voice AI Hackathon (Track 1: The Voice AI Agent).**

LedgerVoice AI is an owner-facing, real-time phone bookkeeping, invoice fraud-audit, and **OBBBA Form `1099-NEC` (`2026: $2,000` · `2027: $2,100`)** guard hotline powered by **Twilio ConversationRelay**. Hands-busy U.S. contractors, truckers, nail-salon, and restaurant owners call `+1 (877) 813-1440` (in **English `en-US`**, **Spanish `es-US`**, or **Vietnamese `vi-VN`**), speak **multiple expenses or sales across one natural conversation** (up to 20 items queued without losing earlier items), hear deterministic integer-money auditing + aviation-style **ATC Read-Back & DTMF (`Press 1`) confirmation**, and watch every entry lock live into a tamper-evident **SHA-256 Ledger** with 1-tap CPA CSV export.

## Key Capabilities Built for Real U.S. Small Businesses
- **Natural Multi-Item Voice Conversations:** Dictate 1 to 20 entries in a single call or single breath ("Paid Minh $350 by Zelle, bought $120 supplies at Home Depot, paid Tony $200 cash"), fill missing amounts across turns, correct amounts or payment methods mid-call, undo mistakes via immutable `CREDIT_MEMO`, and confirm the whole batch once (`Press 1` or say *"confirm"*).
- **OBBBA IRS `1099-NEC` (`$2,000` in 2026 / `$2,100` in 2027) & Per-Vendor W-9 Guard:** Separates `1099-NEC` payment methods (Zelle/Check/ACH/Cash) from `1099-K` card/app platforms (Card/Venmo/PayPal), tracks per-vendor W-9 status (1-tap UI toggle or voice `"I have Minh's W-9"`), flags 24% backup withholding risk, and computes live **25% quarterly estimated tax reserve** (`Form 1040-ES`) KPIs.
- **Deterministic Fraud & Commingling Protection:** Non-interruptible **BEC Wire-Fraud** hard stop on suspicious vendor bank changes, personal-vs-business commingling audit alerts, IRS 2026 mileage calculator (`72.5c/mi`), and PCI/SSN/CVV/EIN redaction before logging or TTS.
- **Independent Trilingual Web Companion (`EN | VI | ES`):** Instant UI language toggle (independent of voice language), isolated per-tab browser call simulator with continuous hands-free mic + `New Call` reset, masked caller phone privacy (`+141***9922`), and one-click QuickBooks/CPA CSV export hardened against CSV formula injection.

## Repository Layout (Strict `factory/` vs. `product/` Separation)
- `product/core/`: **100% Python stdlib** financial, security, SQLite WAL idempotency, SHA-256 hash chain, and multi-year IRS `1099-NEC` / BEC fraud rules (zero external runtime dependencies).
- `product/voice/`: Twilio ConversationRelay protocol state machine (`relay_protocol.py`), zero-trust low-latency LLM extraction adapter (`llm_adapter.py`: **Gemini 3.1 Flash Lite** with `thinking_budget=0` & `1024`-token batch JSON budget primary -> automatic failover to **Groq Qwen3.8 27B** on timeout `> 1.5s` or HTTP `429/5xx` -> deterministic offline parser), optional Twilio REST SMS receipt client (`sms_receipt.py`), and FastAPI WebSocket server (`server.py`).
- `web/`: Live OLED Dark Web Companion Card (`EN | VI | ES`), 1099-NEC + W-9 tracker, quarterly tax reserve KPI, and isolated hands-free browser call simulator (zero inline scripts/styles, strict CSP, DOM built with `textContent`, responsive `360px/390px` mobile & `1440px` desktop).
- `factory/` & `factory_kit/`: 2-Tier Software Factory control artifacts (`SPEC_1_PAGE.md`, `feature_list.json` v2.0, `PROOF_30S_LATEST.md`) and MIT-clean 6-block gate kit.
- `render.yaml` & `requirements.txt`: Render HTTPS deployment blueprint (`free` plan for development; switch to `starter` during the judging window, with **no Persistent Disk** so zero-downtime deploy & auto-rollback stay active via `/health`).

## 5 Zero-Trust Engineering Locks
1. **Exact Integer Money Math (`int`):** USD cents / VND dong only — LLM never controls arithmetic, audit verdicts, or `DTMF 1` confirmation.
2. **Call Idempotency (`CallSid + turn_id`):** SQLite WAL + sequential `SHA-256` hash chain prevents duplicates on dropped calls and detects silent DB tampering.
3. **Fail-Closed Twilio Webhook Security:** Strict `X-Twilio-Signature` HMAC-SHA1 check on `POST /twiml` returns HTTP `403` whenever secret or header is empty, plus a `64 KB` payload cap and safe `/twiml/fallback` hangup vs. failover detection.
4. **Hardened Multilingual ConversationRelay & Barge-In:** `speechModel="nova-3-general"`, `echoPromptFiltering="true"`, `applicationReconnect="true"`, `welcomeGreetingInterruptible="dtmf"`, RFC 6455 WebSocket ping + dashboard heartbeat every `25s`, `interruptSensitivity="low"`, `ignoreBackchannel="true"`, `dtmfDetection="true"`, LLM history truncation by `utteranceUntilInterrupt`, Markdown/JSON stripping before TTS, and dedicated `<Language code="vi-VN">` using **Google TTS WaveNet / Chirp 3 HD** or **ElevenLabs Flash v2.5** (Multilingual v2 is blocked).
5. **100% Synthetic Demo Data & MIT Clean-Room Firewall:** Zero private credentials, emails, local paths, or real customer data; caller phone numbers masked on UI and APIs.

> **IRS Compliance Note:** All taxable income must still be reported to the IRS even when annual payments fall below the Form `1099-NEC` reporting threshold (`$2,000` for tax year `2026`, `$2,100` for tax year `2027`).

## Run Locally
```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
copy .env.example .env
.venv/Scripts/python -m uvicorn product.voice.server:app --host 127.0.0.1 --port 8080 --ws-ping-interval 25 --ws-ping-timeout 20 --timeout-keep-alive 75
```
Open `http://127.0.0.1:8080` to use the Live Web Companion Card, 1099-NEC/W-9 tracker, and trilingual browser call simulator (works immediately even with zero API keys).

## Connect Real Twilio `+1` Voice Hotline (Render HTTPS)
1. Deploy via `render.yaml` (`plan: free` while developing; switch to `plan: starter` during the judging window — do **not** attach a Persistent Disk and do **not** rely on Free + external ping bots during judging).
2. Set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER` (Toll-Free `+1 877/888` on a Pay-As-You-Go account), `PUBLIC_BASE_URL` (e.g., `https://your-service.onrender.com`), `GEMINI_API_KEY`, and `GROQ_API_KEY` (plus `LEDGERVOICE_SMS_ENABLED=0` unless Toll-Free SMS verification is approved).
3. In Twilio Console -> Phone Numbers -> your `+1` Toll-Free number -> **Voice Configuration** -> *A call comes in* -> **Webhook (`HTTP POST`)**: `https://your-service.onrender.com/twiml`.

## Full Quality Gate Verification
```bash
python scripts/pre_push_check.py
```
Runs Ruff lint, strict Mypy typecheck, 6-block factory gate, MIT clean-room leak guard, and the full 100+ test Pytest suite (~90% coverage).

## License
Released under the [MIT License](./LICENSE).
