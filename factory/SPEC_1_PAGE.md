# SPEC_1_PAGE.md — LedgerVoice AI (Twilio Voice AI Hackathon · Track 1)

## 1. Problem Statement & Target US Market
Over 33 million U.S. small businesses—especially hands-busy **field contractors (`1099` trades), owner-operator truckers, and multilingual immigrant shop owners** (21–24% of U.S. entrepreneurs; ~770,000+ with Limited English Proficiency, led by Spanish 67.6% and Vietnamese 6.4%)—work away from keyboards all day. Late-night manual entry creates "lag-to-bill" cash-flow delays, zero-digit typos, Business Email Compromise (BEC) invoice fraud ($3.05B U.S. losses per FBI IC3), and IRS tax surprises during January–February filing season—especially under the **2026 OBBBA `$2,000` Form `1099-NEC` reporting threshold**.

**LedgerVoice AI** is an **owner-facing, real-time phone bookkeeping, invoice fraud-audit, and IRS `1099-NEC` guard hotline** powered by **Twilio Agent Connect / ConversationRelay**. Unlike generic customer-facing AI receptionists that callers hang up on, the business owner calls their own trusted `+1` hotline hands-free (in English, Spanish, or Vietnamese), speaks sales, subcontractor payouts, or supplier bills naturally, gets instant deterministic integer-money auditing + aviation-style **Read-Back & DTMF (`Press 1`) confirmation**, and sees a live tamper-evident **SHA-256 web ledger card / SMS summary** in English IRS format (USD + Schedule C + `1099-NEC` alerts).

## 2. Inputs, Outputs & Explicit Non-Goals
- **Inputs:**
  - Trusted inbound calls via Twilio (`POST /twiml` webhook + `WSS /ws` ConversationRelay / Agent Connect) with 3-second upfront AI & audit-logging disclosure (50-state call-consent safe).
  - Pre-declared Twilio `<Language>` profiles: **`en-US`** (default) + **`es-US`** (Spanish / Spanglish via Deepgram Nova-3) + **`vi-VN`** (dedicated monolingual switch via ConversationRelay `{"type":"language"}` / DTMF `3`, never routed through `multi`).
  - Spoken order/payout/bill utterances, `DTMF` confirmations (`1` confirm, `2` edit, `3` switch language), and barge-in `interrupt` events.
- **Outputs:**
  - Sub-800ms streaming TTS responses (concise `<= 240` chars, zero Markdown, aviation-grade numeric Read-Back).
  - Deterministic integer audit verdict (`AUTO_APPROVE`, `FLAG_FOR_REVIEW`, `REJECT_FRAUD`) catching line-math errors, duplicate bills, price spikes (`> 30%`), BEC wire-change signals, and **IRS 2026 `1099-NEC` `$2,000` threshold proximity (`85%` / `100%`) + `W-9` reminders**.
  - Persistent SQLite WAL ledger (`UNIQUE(call_sid, turn_id)` idempotency + SHA-256 hash chain) + real-time web verification card & SMS receipt summary (solving phone-only visual blindness).
- **Explicit Non-Goals (Out of Scope for Hackathon):**
  - Outbound cold-calling / AI robocalls (strict TCPA avoidance).
  - Medical/PHI intake (HIPAA) or spoken credit-card numbers (PCI-DSS).
  - Direct bank OAuth/ACH transfers, multi-tenant enterprise RBAC, or custom STT/TTS model training.

## 3. Pre-Mortem (5 Failure Modes That Could Break Live Judging)
1. **Judge Dials `+1` During Cold Start or LLM Delay (> 1s Dead Air):**
   - *Mitigation:* Hard `time.monotonic()` turn budget (`<= 4.5s`), streaming LLM + natural tool-wait filler, deterministic rule-based fallback, and Render health-check readiness.
2. **Job-Site Noise, Barge-In, or Deepgram `multi` Garbling Vietnamese:**
   - *Mitigation:* Configure ConversationRelay with `interruptSensitivity="low"`, `ignoreBackchannel="true"`, domain `hints` (`1099-NEC, Schedule C, W-9, invoice, subtotal`; never PCI), instant `interrupt` cancellation, and explicit dedicated `<Language code="vi-VN">` switching (never `multi` for Vietnamese).
3. **ASR Mishears Numbers (`15` vs `50`) or Dropped Call Duplicates Entry:**
   - *Mitigation:* Deterministic integer recomputation (`qty * unit_price`), mandatory ATC-style Read-Back + `DTMF 1` / live web confirmation, and `UNIQUE(call_sid, turn_id)` in SQLite WAL.
4. **Spoofed Webhook Hits `/twiml` Without Valid Signature:**
   - *Mitigation:* Fail-closed HMAC-SHA1 `X-Twilio-Signature` check (empty secret/header -> `False` -> HTTP `403`) + `64 KB` body cap.
5. **Spoken Prompt Injection or Unaudited AI Math Corrupts Books:**
   - *Mitigation:* Deterministic spoken prompt-injection shield (English/Spanish/Vietnamese) + integer verifier overrides LLM arithmetic + SHA-256 hash chain detects DB tampering.

## 4. Measurable Acceptance Criteria
- [x] **Phase 1 (Day-1 Locks & 2-Tier Factory Pilot #1):** `product/core/` is 100% Python stdlib; `pre_push_check.py` passes (`ruff`, `mypy`, 6-block `factory_gate.py`, MIT clean guard, `pytest --cov=product/core >= 80%`, AST mutation `>= 80%`).
- [x] **Phase 2 (BATCH_02 + BATCH_03 Live Twilio & Web):** `product/core/us_audit_rules.py` (`1099-NEC $2,000`, `Schedule C`, BEC, Read-Back), FastAPI Twilio ConversationRelay server (`POST /twiml`, `WSS /ws/twilio`, `en-US` / `es-US` / `vi-VN` + `DTMF` + `interrupt`), Groq/Gemini Flash adapter with deterministic fallback, Twilio SMS receipt client, and live OLED Dark web verification card + browser simulator (`web/`).
- [ ] **Submission Ready (Before 2027-01-25 17:00 PT / 2027-01-26 08:00 VN):** Public MIT GitHub repo (`LICENSE` visible at top), live HTTPS Render server + working US `+1` number, and YouTube demo `< 3 min` with live call audible in the first 10–15 seconds.
