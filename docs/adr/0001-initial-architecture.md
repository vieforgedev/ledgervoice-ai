# ADR-0001: Initial Architecture — Pure-Stdlib Financial Core + Twilio Voice Shell

- **Status:** Accepted
- **Date:** 2026-12-11
- **Context:** LedgerVoice AI targets Twilio Voice AI Hackathon (Track 1: The Voice AI Agent). Phone calls require sub-second conversational responsiveness, reliable barge-in handling, fail-closed webhook security, and zero arithmetic hallucinations on financial ledgers.

## Decision
1. **Functional Core, Imperative Shell:**
   - Keep `core/` 100% Python standard library (`models.py`, `twilio_security.py`, `call_session.py`, `voice_policy.py`, plus upcoming deterministic verifier/tools).
   - Isolate Twilio Agent Connect / ConversationRelay WebSocket and HTTP adapters in a thin `voice/` shell deployed on HTTPS Render.
2. **Exact Integer Minor Units:**
   - Represent all monetary values strictly as `int` minor units (`USD` cents, `VND` dong). Reject `bool` and `float` at domain boundaries (`Parse, Don't Validate`).
3. **SQLite WAL + Composite Idempotency + SHA-256 Chain:**
   - Persist call turns with `UNIQUE(call_sid, turn_id)` and append confirmed ledger entries with `prev_hash -> entry_hash` SHA-256 chaining using `PRAGMA journal_mode=WAL` and explicit `contextlib.closing(conn)`.
4. **Fail-Closed Twilio Signature Validation:**
   - Verify `X-Twilio-Signature` using RFC-compliant Twilio URL + sorted form parameter HMAC-SHA1 with `hmac.compare_digest`. Empty `auth_token` or missing signature MUST return `False`.
5. **Monotonic Latency & TTS Length Ceilings:**
   - Track all turn deadlines with `time.monotonic()` and sanitize/cap spoken responses before streaming tokens back to Twilio TTS.

## Consequences
- **Positive:** Core logic executes and mutates in milliseconds with zero network or external package flakiness; live Twilio layer can swap between Agent Connect and direct ConversationRelay without touching financial invariants.
- **Trade-off:** Async WebSocket transport lives in optional `[voice]` dependencies rather than `core/`.
