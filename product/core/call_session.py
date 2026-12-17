"""SQLite WAL Call-Session Idempotency & SHA-256 Hash-Chained Ledger Store.

Guarantees:
  - Composite UNIQUE(call_sid, turn_id) prevents duplicate entries on call drops
    or Twilio webhook retries.
  - Sequential SHA-256 hash chain detects silent SQLite row tampering.
  - WAL mode + busy_timeout + explicit contextlib.closing(conn) prevents locks
    and Windows file-handle leaks.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from product.core.models import VoiceLedgerEntry, VoiceLineItem

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ledger_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at_utc TEXT NOT NULL,
    call_sid TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    merchant TEXT NOT NULL,
    normalized_merchant TEXT NOT NULL,
    entry_type TEXT NOT NULL,
    currency TEXT NOT NULL,
    claimed_total_minor INTEGER NOT NULL,
    verified_total_minor INTEGER NOT NULL,
    tax_minor INTEGER NOT NULL,
    has_math_mismatch INTEGER NOT NULL,
    confirmation_status TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    UNIQUE (call_sid, turn_id)
);

CREATE INDEX IF NOT EXISTS idx_ledger_currency_type
    ON ledger_entries (currency, entry_type, confirmation_status);
"""


def compute_entry_hash(
    entry: VoiceLedgerEntry,
    confirmation_status: str,
    prev_hash: str = "GENESIS",
) -> str:
    """Compute canonical SHA-256 chain hash for a voice ledger entry."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "call_sid": entry.call_sid,
            "turn_id": entry.turn_id,
            "normalized_merchant": entry.normalized_merchant,
            "entry_type": entry.entry_type.upper(),
            "currency": entry.currency.upper(),
            "claimed_total_minor": entry.claimed_total_minor,
            "verified_total_minor": entry.computed_total_minor,
            "tax_minor": entry.computed_tax_minor,
            "confirmation_status": confirmation_status.upper(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class CallLedgerStore:
    """Thread-safe SQLite WAL store with (CallSid, turn_id) idempotency & SHA-256 chain."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.executescript(SCHEMA_SQL)

    def record_entry_idempotent(
        self,
        entry: VoiceLedgerEntry,
        confirmation_status: str = "CONFIRMED",
    ) -> tuple[int, bool]:
        """Insert a voice ledger entry once per (call_sid, turn_id).

        Returns (record_id, created_new):
          - (new_id, True) on first write
          - (existing_id, False) if (call_sid, turn_id) was already recorded
        """
        status = confirmation_status.strip().upper()
        if status not in {"PENDING", "CONFIRMED", "REJECTED"}:
            raise ValueError(f"Unsupported confirmation_status: {confirmation_status}")

        now_utc = datetime.now(timezone.utc).isoformat()
        with contextlib.closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = conn.execute(
                    "SELECT id FROM ledger_entries WHERE call_sid = ? AND turn_id = ? LIMIT 1",
                    (entry.call_sid, entry.turn_id),
                ).fetchone()
                if existing is not None:
                    conn.commit()
                    return int(existing["id"]), False

                latest = conn.execute(
                    "SELECT entry_hash FROM ledger_entries ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = str(latest["entry_hash"]) if latest is not None else "GENESIS"
                entry_hash = compute_entry_hash(entry, status, prev_hash=prev_hash)
                payload = entry.to_dict()
                payload["confirmation_status"] = status

                cur = conn.execute(
                    """
                    INSERT INTO ledger_entries (
                        created_at_utc, call_sid, turn_id, merchant, normalized_merchant,
                        entry_type, currency, claimed_total_minor, verified_total_minor,
                        tax_minor, has_math_mismatch, confirmation_status,
                        prev_hash, entry_hash, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now_utc,
                        entry.call_sid,
                        entry.turn_id,
                        entry.merchant,
                        entry.normalized_merchant,
                        entry.entry_type.upper(),
                        entry.currency.upper(),
                        entry.claimed_total_minor,
                        entry.computed_total_minor,
                        entry.computed_tax_minor,
                        1 if entry.has_math_mismatch else 0,
                        status,
                        prev_hash,
                        entry_hash,
                        json.dumps(payload, ensure_ascii=False),
                    ),
                )
                row_id = int(cur.lastrowid or 0)
                conn.commit()
                return row_id, True
            except Exception:
                conn.rollback()
                raise

    def verify_hash_chain(self) -> tuple[bool, int]:
        """Recompute SHA-256 chain across every row to detect silent DB tampering."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, call_sid, turn_id, normalized_merchant, entry_type, currency,
                       claimed_total_minor, verified_total_minor, tax_minor,
                       confirmation_status, prev_hash, entry_hash, payload_json
                FROM ledger_entries
                ORDER BY id ASC
                """
            ).fetchall()

        expected_prev = "GENESIS"
        for row in rows:
            row_id = int(row["id"])
            if str(row["prev_hash"]) != expected_prev:
                return False, row_id
            try:
                payload: dict[str, Any] = json.loads(str(row["payload_json"]))
            except ValueError:
                return False, row_id

            if (
                str(payload.get("call_sid", "")) != str(row["call_sid"])
                or str(payload.get("turn_id", "")) != str(row["turn_id"])
                or int(payload.get("computed_total_minor", -1)) != int(row["verified_total_minor"])
                or int(payload.get("claimed_total_minor", -1)) != int(row["claimed_total_minor"])
                or str(payload.get("confirmation_status", "")) != str(row["confirmation_status"])
            ):
                return False, row_id

            canonical = json.dumps(
                {
                    "prev_hash": expected_prev,
                    "call_sid": str(row["call_sid"]),
                    "turn_id": str(row["turn_id"]),
                    "normalized_merchant": str(row["normalized_merchant"]),
                    "entry_type": str(row["entry_type"]),
                    "currency": str(row["currency"]),
                    "claimed_total_minor": int(row["claimed_total_minor"]),
                    "verified_total_minor": int(row["verified_total_minor"]),
                    "tax_minor": int(row["tax_minor"]),
                    "confirmation_status": str(row["confirmation_status"]),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if recomputed != str(row["entry_hash"]):
                return False, row_id
            expected_prev = recomputed
        return True, len(rows)

    def ytd_total_minor(self, currency: str, entry_type: str = "SALE") -> int:
        """Sum confirmed verified totals in exact integer minor units."""
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT COALESCE(SUM(verified_total_minor), 0) AS total
                FROM ledger_entries
                WHERE currency = ? AND entry_type = ? AND confirmation_status = 'CONFIRMED'
                """,
                (currency.upper(), entry_type.upper()),
            ).fetchone()
            return int(row["total"]) if row is not None else 0

    def merchant_ytd_total_minor(
        self,
        normalized_merchant: str,
        currency: str = "USD",
        entry_type: str = "EXPENSE",
    ) -> int:
        """Sum confirmed totals for one vendor/subcontractor (for IRS 1099-NEC tracking)."""
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT COALESCE(SUM(verified_total_minor), 0) AS total
                FROM ledger_entries
                WHERE normalized_merchant = ? AND currency = ? AND entry_type = ?
                  AND confirmation_status = 'CONFIRMED'
                """,
                (normalized_merchant.strip().lower(), currency.upper(), entry_type.upper()),
            ).fetchone()
            return int(row["total"]) if row is not None else 0

    def merchant_historical_totals_minor(
        self,
        normalized_merchant: str,
        currency: str = "USD",
        limit: int = 20,
    ) -> tuple[int, ...]:
        """Return recent confirmed verified totals for price-spike anomaly checks."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT verified_total_minor FROM ledger_entries
                WHERE normalized_merchant = ? AND currency = ? AND confirmation_status = 'CONFIRMED'
                ORDER BY id DESC LIMIT ?
                """,
                (normalized_merchant.strip().lower(), currency.upper(), max(1, limit)),
            ).fetchall()
            return tuple(int(r["verified_total_minor"]) for r in rows)

    def get_entry_hash(self, record_id: int) -> str:
        """Return the SHA-256 hash fingerprint for a persisted ledger entry."""
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT entry_hash FROM ledger_entries WHERE id = ? LIMIT 1",
                (int(record_id),),
            ).fetchone()
            return str(row["entry_hash"]) if row is not None else ""

    def count_entries(self) -> int:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM ledger_entries").fetchone()
            return int(row["cnt"]) if row is not None else 0

    def list_recent_entries(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return newest ledger entries with parsed metadata for the live dashboard."""
        bounded = max(1, min(200, int(limit)))
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, created_at_utc, call_sid, turn_id, merchant, normalized_merchant,
                       entry_type, currency, claimed_total_minor, verified_total_minor,
                       tax_minor, has_math_mismatch, confirmation_status,
                       prev_hash, entry_hash, payload_json
                FROM ledger_entries
                ORDER BY id DESC
                LIMIT ?
                """,
                (bounded,),
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                payload = json.loads(str(row["payload_json"]))
            except ValueError:
                payload = {}
            results.append(
                {
                    "id": int(row["id"]),
                    "created_at_utc": str(row["created_at_utc"]),
                    "call_sid": str(row["call_sid"]),
                    "turn_id": str(row["turn_id"]),
                    "merchant": str(row["merchant"]),
                    "normalized_merchant": str(row["normalized_merchant"]),
                    "entry_type": str(row["entry_type"]),
                    "currency": str(row["currency"]),
                    "claimed_total_minor": int(row["claimed_total_minor"]),
                    "verified_total_minor": int(row["verified_total_minor"]),
                    "tax_minor": int(row["tax_minor"]),
                    "has_math_mismatch": bool(row["has_math_mismatch"]),
                    "confirmation_status": str(row["confirmation_status"]),
                    "prev_hash": str(row["prev_hash"]),
                    "entry_hash": str(row["entry_hash"]),
                    "short_hash": str(row["entry_hash"])[:8],
                    "notes": str(payload.get("notes", "")),
                    "items": payload.get("items", []),
                }
            )
        return results

    def list_vendor_1099_summary(
        self,
        currency: str = "USD",
        threshold_minor: int = 200_000,
    ) -> list[dict[str, Any]]:
        """Aggregate confirmed EXPENSE totals by vendor for 2026 IRS 1099-NEC tracking."""
        safe_threshold = max(1, int(threshold_minor))
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT normalized_merchant,
                       MAX(merchant) AS display_merchant,
                       COUNT(*) AS payout_count,
                       COALESCE(SUM(verified_total_minor), 0) AS ytd_minor
                FROM ledger_entries
                WHERE currency = ? AND entry_type = 'EXPENSE' AND confirmation_status = 'CONFIRMED'
                GROUP BY normalized_merchant
                ORDER BY ytd_minor DESC, normalized_merchant ASC
                """,
                (currency.upper(),),
            ).fetchall()

        summary: list[dict[str, Any]] = []
        for row in rows:
            ytd_minor = int(row["ytd_minor"])
            pct = (ytd_minor * 100) // safe_threshold
            if ytd_minor >= safe_threshold:
                status = "EXCEEDED_W9_REQUIRED"
            elif pct >= 85:
                status = "APPROACHING_1099"
            else:
                status = "BELOW_THRESHOLD"
            summary.append(
                {
                    "normalized_merchant": str(row["normalized_merchant"]),
                    "merchant": str(row["display_merchant"]),
                    "payout_count": int(row["payout_count"]),
                    "ytd_minor": ytd_minor,
                    "threshold_minor": safe_threshold,
                    "threshold_pct": pct,
                    "status": status,
                }
            )
        return summary

    def summary_metrics(self, threshold_minor: int = 200_000) -> dict[str, Any]:
        """Compute live integer KPI summary and SHA-256 chain verification status."""
        chain_valid, verified_rows = self.verify_hash_chain()
        vendors = self.list_vendor_1099_summary(currency="USD", threshold_minor=threshold_minor)
        alert_vendors = sum(1 for v in vendors if v["status"] != "BELOW_THRESHOLD")
        return {
            "entries_count": self.count_entries(),
            "usd_sales_minor": self.ytd_total_minor("USD", "SALE"),
            "usd_expenses_minor": self.ytd_total_minor("USD", "EXPENSE"),
            "vnd_sales_minor": self.ytd_total_minor("VND", "SALE"),
            "vnd_expenses_minor": self.ytd_total_minor("VND", "EXPENSE"),
            "chain_valid": chain_valid,
            "verified_rows": verified_rows,
            "vendors_1099_alert_count": alert_vendors,
            "vendors_1099": vendors,
        }

    def seed_synthetic_demo_data(self) -> int:
        """Seed 100% fictional U.S. small-business entries idempotently when empty."""
        if self.count_entries() > 0:
            return 0
        fixtures = (
            VoiceLedgerEntry(
                call_sid="CA_DEMO_SEED_001",
                turn_id="seed-001",
                merchant="Mike Plumbing",
                entry_type="EXPENSE",
                currency="USD",
                items=(
                    VoiceLineItem(
                        description="Copper rough-in subcontractor labor",
                        quantity=1,
                        unit_price_minor=175_000,
                        claimed_line_total_minor=175_000,
                    ),
                ),
                claimed_total_minor=175_000,
                notes="Synthetic YTD subcontractor baseline ($1,750 — 87% of 2026 1099-NEC $2,000 limit)",
            ),
            VoiceLedgerEntry(
                call_sid="CA_DEMO_SEED_001",
                turn_id="seed-002",
                merchant="Sunrise Nail Supply",
                entry_type="EXPENSE",
                currency="USD",
                items=(
                    VoiceLineItem(
                        description="Gel polish & manicure consumables",
                        quantity=6,
                        unit_price_minor=7_000,
                        claimed_line_total_minor=42_000,
                    ),
                ),
                claimed_total_minor=42_000,
                notes="Synthetic nail salon supply restock (Schedule C Line 22)",
            ),
            VoiceLedgerEntry(
                call_sid="CA_DEMO_SEED_001",
                turn_id="seed-003",
                merchant="Harbor Bean Coffee Roasters",
                entry_type="SALE",
                currency="USD",
                items=(
                    VoiceLineItem(
                        description="Daily counter & catering gross sales",
                        quantity=1,
                        unit_price_minor=128_000,
                        claimed_line_total_minor=128_000,
                    ),
                ),
                claimed_total_minor=128_000,
                notes="Synthetic daily counter sales (Schedule C Line 1)",
            ),
        )
        inserted = 0
        for entry in fixtures:
            _, created = self.record_entry_idempotent(entry, confirmation_status="CONFIRMED")
            if created:
                inserted += 1
        return inserted
