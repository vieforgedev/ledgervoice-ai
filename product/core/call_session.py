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
import csv
import hashlib
import io
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from product.core.models import VoiceLedgerEntry, VoiceLineItem, compute_tax_minor
from product.core.us_market_utils import (
    canonical_merchant_key,
    is_1099_nec_eligible_rail,
    is_1099_nec_exempt_retail_vendor,
    us_local_tax_year,
)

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

CREATE TABLE IF NOT EXISTS vendor_profiles (
    normalized_merchant TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    has_w9 INTEGER NOT NULL DEFAULT 0,
    updated_at_utc TEXT NOT NULL
);
"""


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe_text(value: Any) -> str:
    """Neutralize OWASP CSV/Excel Formula & Newline Breakout Injection on text columns."""
    raw = str(value if value is not None else "")
    if not raw:
        return ""
    # Fold CR/LF to spaces so embedded newlines can NEVER break out into a new formula row
    s = raw.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    if s[0] in _CSV_FORMULA_PREFIXES or s.lstrip(" ")[0:1] in _CSV_FORMULA_PREFIXES:
        return "'" + s
    return s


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
        """Sum confirmed 1099-NEC-eligible totals for one canonical vendor (subtracts Credit Memos)."""
        key = canonical_merchant_key(normalized_merchant)
        cur = currency.upper()
        etype = entry_type.upper()
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT entry_type, verified_total_minor, payload_json
                FROM ledger_entries
                WHERE normalized_merchant = ? AND currency = ?
                  AND entry_type IN (?, 'CREDIT_MEMO')
                  AND confirmation_status = 'CONFIRMED'
                """,
                (key, cur, etype),
            ).fetchall()
        total = 0
        for row in rows:
            try:
                payload = json.loads(str(row["payload_json"]))
            except ValueError:
                payload = {}
            pm = str(payload.get("payment_method", "unspecified"))
            if etype == "EXPENSE" and not is_1099_nec_eligible_rail(pm):
                continue
            amt = int(row["verified_total_minor"])
            if str(row["entry_type"]).upper() == "CREDIT_MEMO":
                total -= amt
            else:
                total += amt
        return max(0, total)

    def merchant_historical_totals_minor(
        self,
        normalized_merchant: str,
        currency: str = "USD",
        limit: int = 20,
    ) -> tuple[int, ...]:
        """Return recent confirmed verified totals for price-spike anomaly checks."""
        key = canonical_merchant_key(normalized_merchant)
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT verified_total_minor FROM ledger_entries
                WHERE normalized_merchant = ? AND currency = ?
                  AND entry_type IN ('EXPENSE', 'SALE')
                  AND confirmation_status = 'CONFIRMED'
                ORDER BY id DESC LIMIT ?
                """,
                (key, currency.upper(), max(1, limit)),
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

    def set_vendor_w9_status(self, merchant: str, has_w9: bool) -> dict[str, Any]:
        """Record or update per-vendor Form W-9 on-file status in SQLite (U08)."""
        display = " ".join(merchant.strip().split())[:80]
        if not display:
            raise ValueError("merchant must be non-empty")
        key = canonical_merchant_key(display)
        now_utc = datetime.now(timezone.utc).isoformat()
        flag = 1 if has_w9 else 0
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO vendor_profiles (normalized_merchant, display_name, has_w9, updated_at_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(normalized_merchant) DO UPDATE SET
                    display_name = excluded.display_name,
                    has_w9 = excluded.has_w9,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (key, display, flag, now_utc),
            )
        return {
            "normalized_merchant": key,
            "merchant": display,
            "has_w9": bool(flag),
            "updated_at_utc": now_utc,
        }

    def get_vendor_w9_status(self, merchant: str) -> bool:
        """Return True if a Form W-9 is recorded on file for this canonical vendor (U08)."""
        key = canonical_merchant_key(merchant)
        if not key:
            return False
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT has_w9 FROM vendor_profiles WHERE normalized_merchant = ? LIMIT 1",
                (key,),
            ).fetchone()
            return bool(int(row["has_w9"])) if row is not None else False

    def list_vendor_w9_map(self) -> dict[str, bool]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute("SELECT normalized_merchant, has_w9 FROM vendor_profiles").fetchall()
            return {str(r["normalized_merchant"]): bool(int(r["has_w9"])) for r in rows}

    def latest_reversible_entry_id(self, call_sid: str = "") -> int | None:
        """Return the newest non-CREDIT_MEMO confirmed entry ID (optionally scoped to call_sid) not yet reversed."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, call_sid, entry_type, payload_json
                FROM ledger_entries
                WHERE confirmation_status = 'CONFIRMED'
                ORDER BY id DESC
                LIMIT 100
                """
            ).fetchall()
        reversed_ids: set[int] = set()
        for row in rows:
            if str(row["entry_type"]).upper() == "CREDIT_MEMO":
                try:
                    payload = json.loads(str(row["payload_json"]))
                    rev_of = payload.get("reversal_of_id")
                    if isinstance(rev_of, int):
                        reversed_ids.add(rev_of)
                except ValueError:
                    pass
        target_sid = call_sid.strip()
        for row in rows:
            if str(row["entry_type"]).upper() == "CREDIT_MEMO":
                continue
            rid = int(row["id"])
            if rid in reversed_ids:
                continue
            if target_sid and str(row["call_sid"]) != target_sid:
                continue
            return rid
        return None

    def list_recent_entries(
        self,
        limit: int = 50,
        *,
        caller_filter: str = "",
    ) -> list[dict[str, Any]]:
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

        filt = caller_filter.strip().lower()
        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                payload = json.loads(str(row["payload_json"]))
            except ValueError:
                payload = {}
            caller_phone = str(payload.get("caller_phone", ""))
            call_sid_str = str(row["call_sid"])
            if filt and filt not in call_sid_str.lower() and filt not in caller_phone.lower():
                continue
            pm = str(payload.get("payment_method", "unspecified"))
            results.append(
                {
                    "id": int(row["id"]),
                    "created_at_utc": str(row["created_at_utc"]),
                    "call_sid": call_sid_str,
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
                    "payment_method": pm,
                    "irs_1099_eligible": (
                        is_1099_nec_eligible_rail(pm)
                        and str(row["entry_type"]).upper() == "EXPENSE"
                        and not is_1099_nec_exempt_retail_vendor(str(row["merchant"]))
                    ),
                    "business_purpose": str(payload.get("business_purpose", "")),
                    "tip_minor": int(payload.get("tip_minor", 0) or 0),
                    "retainage_minor": int(payload.get("retainage_minor", 0) or 0),
                    "reversal_of_id": payload.get("reversal_of_id"),
                    "caller_phone": caller_phone,
                }
            )
        return results

    def list_vendor_1099_summary(
        self,
        currency: str = "USD",
        threshold_minor: int = 200_000,
    ) -> list[dict[str, Any]]:
        """Aggregate confirmed 1099-NEC-eligible EXPENSE totals by canonical vendor (less Credit Memos)."""
        safe_threshold = max(1, int(threshold_minor))
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT normalized_merchant, merchant, entry_type, verified_total_minor, payload_json
                FROM ledger_entries
                WHERE currency = ? AND entry_type IN ('EXPENSE', 'CREDIT_MEMO')
                  AND confirmation_status = 'CONFIRMED'
                ORDER BY id ASC
                """,
                (currency.upper(),),
            ).fetchall()

        agg: dict[str, dict[str, Any]] = {}
        for row in rows:
            try:
                payload = json.loads(str(row["payload_json"]))
            except ValueError:
                payload = {}
            pm = str(payload.get("payment_method", "unspecified"))
            if not is_1099_nec_eligible_rail(pm):
                continue
            if is_1099_nec_exempt_retail_vendor(str(row["merchant"])):
                continue
            key = canonical_merchant_key(str(row["normalized_merchant"]))
            bucket = agg.setdefault(
                key,
                {"merchant": str(row["merchant"]), "payout_count": 0, "ytd_minor": 0},
            )
            bucket["merchant"] = str(row["merchant"])
            amt = int(row["verified_total_minor"])
            if str(row["entry_type"]).upper() == "CREDIT_MEMO":
                bucket["ytd_minor"] = max(0, int(bucket["ytd_minor"]) - amt)
            else:
                bucket["payout_count"] = int(bucket["payout_count"]) + 1
                bucket["ytd_minor"] = int(bucket["ytd_minor"]) + amt

        w9_map = self.list_vendor_w9_map()
        summary: list[dict[str, Any]] = []
        for key, bucket in sorted(agg.items(), key=lambda kv: (-int(kv[1]["ytd_minor"]), kv[0])):
            ytd_minor = int(bucket["ytd_minor"])
            pct = (ytd_minor * 100) // safe_threshold
            has_w9 = bool(w9_map.get(key, False))
            if ytd_minor >= safe_threshold:
                status = "THRESHOLD_REACHED_W9_ON_FILE" if has_w9 else "EXCEEDED_W9_REQUIRED"
            elif pct >= 85:
                status = "APPROACHING_1099"
            else:
                status = "BELOW_THRESHOLD"
            summary.append(
                {
                    "normalized_merchant": key,
                    "merchant": str(bucket["merchant"]),
                    "payout_count": int(bucket["payout_count"]),
                    "ytd_minor": ytd_minor,
                    "threshold_minor": safe_threshold,
                    "threshold_pct": pct,
                    "has_w9": has_w9,
                    "status": status,
                }
            )
        return summary

    def record_credit_memo_reversal(
        self,
        original_id: int,
        *,
        reason: str = "Owner reversal",
        call_sid: str = "CA_WEB_REVERSAL",
    ) -> tuple[int, str, dict[str, Any]]:
        """Append an immutable CREDIT_MEMO reversing an existing confirmed entry (never deletes rows)."""
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT id, merchant, entry_type, currency, verified_total_minor, payload_json
                FROM ledger_entries
                WHERE id = ? LIMIT 1
                """,
                (int(original_id),),
            ).fetchone()
        if row is None:
            raise KeyError(f"Ledger entry #{original_id} not found")
        if str(row["entry_type"]).upper() == "CREDIT_MEMO":
            raise ValueError("Cannot reverse an entry that is already a CREDIT_MEMO")
        try:
            payload = json.loads(str(row["payload_json"]))
        except ValueError:
            payload = {}
        amt = int(row["verified_total_minor"])
        pm = str(payload.get("payment_method", "unspecified"))
        cm_entry = VoiceLedgerEntry(
            call_sid=call_sid,
            turn_id=f"reversal-{int(original_id)}",
            merchant=str(row["merchant"]),
            entry_type="CREDIT_MEMO",
            currency=str(row["currency"]),
            items=(
                VoiceLineItem(
                    description=f"Credit Memo reversing entry #{int(original_id)}",
                    quantity=1,
                    unit_price_minor=amt,
                    claimed_line_total_minor=amt,
                ),
            ),
            claimed_total_minor=amt,
            notes=f"Immutable Credit Memo reversing #{int(original_id)}: {reason.strip()[:120]}",
            payment_method=pm,
            reversal_of_id=int(original_id),
            caller_phone=str(payload.get("caller_phone", "")),
        )
        rec_id, created = self.record_entry_idempotent(cm_entry, confirmation_status="CONFIRMED")
        entry_hash = self.get_entry_hash(rec_id)
        return rec_id, entry_hash, {
            "created": created,
            "reversal_of_id": int(original_id),
            "merchant": cm_entry.merchant,
            "currency": cm_entry.currency,
            "reversed_amount_minor": amt,
            "short_hash": entry_hash[:8],
        }

    def export_quickbooks_csv(
        self,
        *,
        caller_filter: str = "",
        tz_name: str = "America/New_York",
    ) -> str:
        """Export QuickBooks Online / CPA-ready CSV with Schedule C, 1099 rail, and SHA-256 audit codes."""
        entries = self.list_recent_entries(limit=200, caller_filter=caller_filter)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Date_US",
                "Record_ID",
                "Entry_Type",
                "Vendor_Name",
                "Canonical_Vendor",
                "Payment_Method",
                "Currency",
                "Verified_Amount",
                "Tip_Payable",
                "Retainage",
                "IRS_1099_NEC_Eligible",
                "Business_Purpose",
                "SHA256_Audit_Code",
                "Notes",
            ]
        )
        for item in reversed(entries):
            raw_ts = str(item["created_at_utc"])
            try:
                parsed_dt = datetime.fromisoformat(raw_ts)
                _, local_date = us_local_tax_year(tz_name, parsed_dt)
            except ValueError:
                local_date = raw_ts[:10]
            cur = str(item["currency"]).upper()
            amt_minor = int(item["verified_total_minor"])
            sign = -1 if str(item["entry_type"]).upper() == "CREDIT_MEMO" else 1
            if cur in {"VND", "JPY"}:
                amt_fmt = str(sign * amt_minor)
                tip_fmt = str(int(item["tip_minor"]))
                ret_fmt = str(int(item["retainage_minor"]))
            else:
                amt_fmt = f"{(sign * amt_minor) / 100:.2f}"
                tip_fmt = f"{int(item['tip_minor']) / 100:.2f}"
                ret_fmt = f"{int(item['retainage_minor']) / 100:.2f}"
            writer.writerow(
                [
                    local_date,
                    item["id"],
                    item["entry_type"],
                    _csv_safe_text(item["merchant"]),
                    _csv_safe_text(item["normalized_merchant"]),
                    _csv_safe_text(item["payment_method"]),
                    cur,
                    amt_fmt,
                    tip_fmt,
                    ret_fmt,
                    "YES" if item["irs_1099_eligible"] else "NO",
                    _csv_safe_text(item["business_purpose"]),
                    item["short_hash"],
                    _csv_safe_text(item["notes"]),
                ]
            )
        return buf.getvalue()

    def query_vendor_or_summary(self, vendor_query: str = "") -> dict[str, Any]:
        """Deterministic read-only lookup for spoken voice queries (zero LLM hallucination, M20)."""
        q_clean = canonical_merchant_key(vendor_query) if vendor_query.strip() else ""
        vendors = self.list_vendor_1099_summary(currency="USD")
        if q_clean:
            for v in vendors:
                if q_clean in v["normalized_merchant"] or v["normalized_merchant"] in q_clean:
                    return {"matched": True, "vendor": v}
            return {"matched": False, "query": vendor_query.strip(), "vendors_count": len(vendors)}
        usd_sales = self.ytd_total_minor("USD", "SALE")
        usd_expenses = self.ytd_total_minor("USD", "EXPENSE")
        tax_base = max(0, usd_sales - usd_expenses) if usd_sales > usd_expenses else usd_sales
        return {
            "matched": True,
            "summary": {
                "entries_count": self.count_entries(),
                "usd_sales_minor": usd_sales,
                "usd_expenses_minor": usd_expenses,
                "net_profit_usd_minor": max(0, usd_sales - usd_expenses),
                "quarterly_tax_reserve_usd_minor": compute_tax_minor(tax_base, 2500),
                "vendors_1099_alert_count": sum(
                    1 for v in vendors if v["status"] in {"EXCEEDED_W9_REQUIRED", "APPROACHING_1099"}
                ),
            },
        }

    def summary_metrics(self, threshold_minor: int = 200_000) -> dict[str, Any]:
        """Compute live integer KPI summary and SHA-256 chain verification status."""
        chain_valid, verified_rows = self.verify_hash_chain()
        vendors = self.list_vendor_1099_summary(currency="USD", threshold_minor=threshold_minor)
        alert_vendors = sum(1 for v in vendors if v["status"] in {"EXCEEDED_W9_REQUIRED", "APPROACHING_1099"})
        usd_sales = self.ytd_total_minor("USD", "SALE")
        usd_expenses = self.ytd_total_minor("USD", "EXPENSE")
        tax_base = max(0, usd_sales - usd_expenses) if usd_sales > usd_expenses else usd_sales
        return {
            "entries_count": self.count_entries(),
            "usd_sales_minor": usd_sales,
            "usd_expenses_minor": usd_expenses,
            "net_profit_usd_minor": max(0, usd_sales - usd_expenses),
            "quarterly_tax_reserve_usd_minor": compute_tax_minor(tax_base, 2500),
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
                payment_method="zelle",
                business_purpose="Commercial copper rough-in labor",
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
                payment_method="check",
                business_purpose="Weekly salon consumables restock",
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
                payment_method="credit_card",
                business_purpose="Daily counter sales",
            ),
        )
        inserted = 0
        for entry in fixtures:
            _, created = self.record_entry_idempotent(entry, confirmation_status="CONFIRMED")
            if created:
                inserted += 1
        return inserted
