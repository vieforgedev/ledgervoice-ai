# AGENTS.md — LedgerVoice AI (2-Tier Factory Pilot #1 · MIT Public Repo)

## Mission & Layout Separation
Build **LedgerVoice AI** for Twilio Voice AI Hackathon (Track 1: The Voice AI Agent) with strict separation:
- `factory/`: 2-Tier Factory control docs (`SPEC_1_PAGE.md`, `feature_list.json` v2.0, `DEBT_ROADMAP.md`, `PROOF_30S_LATEST.md`, `check.md`; `factory_events.db` is gitignored).
- `factory_kit/`: MIT-clean 8-file 2-Tier Software Factory kit (6 Tier-1 blocks + 8 default knobs).
- `product/`: Public MIT product code (`product/core/` is 100% Python stdlib, zero external runtime dependencies).

## Mandatory Commands
- Full pre-push gate (ruff + mypy + 6-block factory gate + MIT guard + pytest coverage):
  `python scripts/pre_push_check.py`
- Run 2-Tier Factory gate & refresh 30s proof card:
  `python scripts/factory_gate.py`
- Run tests directly: `python -m pytest -q`

## Non-Negotiable Rules (5 Day-1 Locks + 2-Tier Factory)
1. **Integer Money Only (`int`):** Store and compute all money in minor units (USD cents / VND dong). Never use `float`.
2. **Call Idempotency (`CallSid + turn_id`):** Guard every write with `UNIQUE(call_sid, turn_id)` in SQLite WAL + SHA-256 chain.
3. **Fail-Closed Twilio Security:** `X-Twilio-Signature` HMAC-SHA1 MUST return `False` whenever secret, URL, or signature is empty.
4. **Monotonic Latency & TTS Hygiene:** Use `time.monotonic()` deadlines, cap spoken replies `<= 240` chars, strip Markdown, handle `interrupt`.
5. **2-Tier Factory Discipline:** Keep `AGENTS.md <= 60` lines, freeze after 3 consecutive slice failures (`SRX-06`), block open `P0` debts without regression tests (`SL-01..05`), and keep 100% synthetic demo data with 0 private/commercial leaks.
