"""Khối 1.2 — Bộ Nhớ Sạch SQLite WAL & Sổ Nợ Hợp Đồng/Kỹ Thuật (100% Python Stdlib, < 5 ms).

Chống thối ngữ cảnh (Context Rot) cho Nhà Máy Phần Mềm 2 Tầng:
  - Lưu sự kiện vận hành (append-only) vào SQLite chế độ WAL (`factory_events.db`).
  - Lưu trạng thái chuỗi lỗi liên tiếp (`failure_streaks`) phục vụ Phanh Đóng Băng 3 Lần (`SRX-06`).
  - Lưu Sổ Nợ Hợp Đồng / Nợ Kỹ Thuật / Nợ Bài Kiểm Thử P0 (`contract_debts`) phục vụ `DEBT_ROADMAP.md` & `SL-01..05`.
  - Lưu mốc Dọn Vườn / Tái Cấu Trúc (`refactor_checkpoints`) phục vụ Nhịp 20% (4-5 lát cắt).
  - Mọi kết nối SQLite đều đóng sạch tường minh (0 ResourceWarning dưới `pytest -W error`).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS factory_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS factory_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    project_id TEXT NOT NULL,
    workshop_id TEXT NOT NULL DEFAULT 'workshop_1_software',
    stage TEXT NOT NULL DEFAULT 'stage_3',
    event_type TEXT NOT NULL,
    feature_id TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'INFO',
    status TEXT NOT NULL DEFAULT 'OK',
    dedup_key TEXT UNIQUE,
    payload_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_events_proj_ts ON factory_events(project_id, ts_utc);
CREATE INDEX IF NOT EXISTS idx_events_type ON factory_events(event_type);

CREATE TABLE IF NOT EXISTS failure_streaks (
    project_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    error_signature TEXT NOT NULL DEFAULT '',
    consecutive_fails INTEGER NOT NULL DEFAULT 0,
    frozen INTEGER NOT NULL DEFAULT 0,
    frozen_at_utc TEXT NOT NULL DEFAULT '',
    override_reason TEXT NOT NULL DEFAULT '',
    last_error_detail TEXT NOT NULL DEFAULT '',
    updated_at_utc TEXT NOT NULL,
    PRIMARY KEY (project_id, feature_id)
);

CREATE TABLE IF NOT EXISTS contract_debts (
    debt_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    workshop_id TEXT NOT NULL DEFAULT 'workshop_1_software',
    kind TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'P1',
    title TEXT NOT NULL,
    due_marker TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'OPEN',
    test_evidence TEXT NOT NULL DEFAULT '',
    created_at_utc TEXT NOT NULL,
    resolved_at_utc TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_debts_proj_status ON contract_debts(project_id, status);

CREATE TABLE IF NOT EXISTS refactor_checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL,
    batch_label TEXT NOT NULL,
    features_completed_count INTEGER NOT NULL DEFAULT 0,
    dead_files_cleaned INTEGER NOT NULL DEFAULT 0,
    rules_pruned INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    ts_utc TEXT NOT NULL
);
"""


class FactoryEventStore:
    """Kho SQLite cục bộ chuẩn WAL cho Tầng 1 Nhà Máy 2 Tầng."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def set_meta(self, key: str, value: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO factory_meta(key, value, updated_at_utc)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at_utc=excluded.updated_at_utc
                """,
                (key.strip(), value, now),
            )

    def get_meta(self, key: str, default: str = "") -> str:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM factory_meta WHERE key = ?", (key.strip(),)).fetchone()
            return str(row["value"]) if row is not None else default

    def append_event(
        self,
        *,
        project_id: str,
        event_type: str,
        workshop_id: str = "workshop_1_software",
        stage: str = "stage_3",
        feature_id: str = "",
        severity: str = "INFO",
        status: str = "OK",
        payload: dict[str, Any] | None = None,
        ts_utc: str = "",
        dedup_key: str | None = None,
    ) -> int:
        ts = ts_utc.strip() or _utc_now()
        payload_txt = json.dumps(payload or {}, ensure_ascii=False)
        with self._connect() as conn:
            if dedup_key:
                existing = conn.execute(
                    "SELECT id FROM factory_events WHERE dedup_key = ?", (dedup_key,)
                ).fetchone()
                if existing is not None:
                    return int(existing["id"])
            cur = conn.execute(
                """
                INSERT INTO factory_events(
                    ts_utc, project_id, workshop_id, stage, event_type,
                    feature_id, severity, status, dedup_key, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    project_id.strip() or "unknown",
                    workshop_id.strip() or "workshop_1_software",
                    stage.strip() or "stage_3",
                    event_type.strip(),
                    feature_id.strip(),
                    severity.strip().upper() or "INFO",
                    status.strip().upper() or "OK",
                    dedup_key,
                    payload_txt,
                ),
            )
            return int(cur.lastrowid or 0)

    def list_events(
        self,
        *,
        project_id: str = "",
        event_type: str = "",
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_id.strip():
            clauses.append("project_id = ?")
            params.append(project_id.strip())
        if event_type.strip():
            clauses.append("event_type = ?")
            params.append(event_type.strip())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM factory_events {where} ORDER BY id DESC LIMIT ?"
        params.append(max(1, int(limit)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            try:
                item["payload"] = json.loads(item.pop("payload_json", "{}"))
            except json.JSONDecodeError:
                item["payload"] = {}
            out.append(item)
        return out

    def sync_from_runs_ledger(self, ledger_path: Path) -> dict[str, int]:
        """Đồng bộ không trùng lặp từ tệp `factory_runs_ledger.jsonl` sang bảng sự kiện SQLite."""
        if not ledger_path.exists():
            return {"scanned": 0, "inserted": 0}
        scanned = 0
        inserted = 0
        with self._connect() as conn:
            for raw in ledger_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                s = raw.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except json.JSONDecodeError:
                    continue
                run_id = str(obj.get("run_id") or "").strip()
                if not run_id:
                    continue
                scanned += 1
                dk = f"ledger_run:{run_id}"
                ex = conn.execute("SELECT id FROM factory_events WHERE dedup_key = ?", (dk,)).fetchone()
                if ex is not None:
                    continue
                sev = "P0" if bool(obj.get("reverted")) else ("P1" if int(obj.get("post_release_defects", 0)) > 0 else "INFO")
                st = "PASS" if bool(obj.get("check_md_passed", True)) else "FAIL"
                conn.execute(
                    """
                    INSERT INTO factory_events(
                        ts_utc, project_id, workshop_id, stage, event_type,
                        feature_id, severity, status, dedup_key, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(obj.get("ts_utc") or _utc_now()),
                        str(obj.get("project_id") or "unknown"),
                        "workshop_1_software",
                        "stage_6",
                        "FACTORY_RUN_RECORDED",
                        str(obj.get("feature_id") or ""),
                        sev,
                        st,
                        dk,
                        json.dumps(obj, ensure_ascii=False),
                    ),
                )
                inserted += 1
        return {"scanned": scanned, "inserted": inserted}

    # --- Sổ Nợ Hợp Đồng / Kỹ Thuật / Nợ Bài Test P0 ---

    def add_debt(
        self,
        *,
        project_id: str,
        kind: str,
        title: str,
        severity: str = "P1",
        due_marker: str = "",
        workshop_id: str = "workshop_1_software",
        debt_id: str = "",
    ) -> dict[str, Any]:
        valid_kinds = {"TECH_DEBT", "API_CONTRACT", "P0_REGRESSION_TEST", "FORESHADOW", "QA_P1"}
        k = kind.strip().upper()
        if k not in valid_kinds:
            raise ValueError(f"kind không hợp lệ '{kind}'. Hợp lệ: {sorted(valid_kinds)}")
        sev = severity.strip().upper()
        if sev not in {"P0", "P1", "P2"}:
            raise ValueError("severity bắt buộc thuộc P0, P1 hoặc P2.")
        now = _utc_now()
        with self._connect() as conn:
            if not debt_id.strip():
                cnt_row = conn.execute("SELECT COUNT(*) AS c FROM contract_debts").fetchone()
                next_num = int(cnt_row["c"]) + 1 if cnt_row else 1
                did = f"DEBT_{next_num:04d}"
                while conn.execute("SELECT 1 FROM contract_debts WHERE debt_id = ?", (did,)).fetchone():
                    next_num += 1
                    did = f"DEBT_{next_num:04d}"
            else:
                did = debt_id.strip()
            conn.execute(
                """
                INSERT INTO contract_debts(
                    debt_id, project_id, workshop_id, kind, severity,
                    title, due_marker, status, test_evidence, created_at_utc, resolved_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', '', ?, '')
                """,
                (
                    did,
                    project_id.strip() or "unknown",
                    workshop_id.strip() or "workshop_1_software",
                    k,
                    sev,
                    title.strip(),
                    due_marker.strip(),
                    now,
                ),
            )
        self.append_event(
            project_id=project_id,
            workshop_id=workshop_id,
            stage="stage_6",
            event_type="DEBT_OPENED",
            feature_id=did,
            severity=sev,
            status="OPEN",
            payload={"debt_id": did, "kind": k, "title": title.strip(), "due_marker": due_marker.strip()},
        )
        return self.get_debt(did) or {}

    def get_debt(self, debt_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM contract_debts WHERE debt_id = ?", (debt_id.strip(),)).fetchone()
            return dict(row) if row is not None else None

    def resolve_debt(
        self,
        debt_id: str,
        *,
        test_evidence: str = "",
        status: str = "RESOLVED",
    ) -> dict[str, Any]:
        st = status.strip().upper()
        if st not in {"RESOLVED", "WAIVED"}:
            raise ValueError("status đóng nợ phải là RESOLVED hoặc WAIVED.")
        cur_debt = self.get_debt(debt_id)
        if cur_debt is None:
            raise KeyError(f"Không tìm thấy khoản nợ '{debt_id}'.")
        if cur_debt["kind"] == "P0_REGRESSION_TEST" and st == "RESOLVED" and not test_evidence.strip():
            raise ValueError("Khoản nợ P0_REGRESSION_TEST bắt buộc phải ghi rõ test_evidence (đường dẫn bài test mới).")
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE contract_debts
                SET status = ?, test_evidence = ?, resolved_at_utc = ?
                WHERE debt_id = ?
                """,
                (st, test_evidence.strip(), now, debt_id.strip()),
            )
        self.append_event(
            project_id=str(cur_debt["project_id"]),
            workshop_id=str(cur_debt["workshop_id"]),
            stage="stage_6",
            event_type="DEBT_CLOSED",
            feature_id=debt_id.strip(),
            severity=str(cur_debt["severity"]),
            status=st,
            payload={"debt_id": debt_id.strip(), "test_evidence": test_evidence.strip()},
        )
        return self.get_debt(debt_id) or {}

    def list_debts(self, *, project_id: str = "", status: str = "") -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_id.strip():
            clauses.append("project_id = ?")
            params.append(project_id.strip())
        if status.strip():
            clauses.append("status = ?")
            params.append(status.strip().upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM contract_debts {where} ORDER BY severity ASC, created_at_utc ASC"
        with self._connect() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def record_refactor_checkpoint(
        self,
        *,
        project_id: str,
        batch_label: str,
        features_completed_count: int,
        dead_files_cleaned: int = 0,
        rules_pruned: int = 0,
        notes: str = "",
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO refactor_checkpoints(
                    project_id, batch_label, features_completed_count,
                    dead_files_cleaned, rules_pruned, notes, ts_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project_id.strip(),
                    batch_label.strip(),
                    int(features_completed_count),
                    int(dead_files_cleaned),
                    int(rules_pruned),
                    notes.strip(),
                    now,
                ),
            )
            cid = int(cur.lastrowid or 0)
        self.append_event(
            project_id=project_id,
            stage="stage_3",
            event_type="REFACTOR_CHECKPOINT",
            feature_id=batch_label,
            payload={
                "checkpoint_id": cid,
                "features_completed_count": int(features_completed_count),
                "dead_files_cleaned": int(dead_files_cleaned),
                "rules_pruned": int(rules_pruned),
            },
        )
        return {
            "id": cid,
            "project_id": project_id.strip(),
            "batch_label": batch_label.strip(),
            "features_completed_count": int(features_completed_count),
            "dead_files_cleaned": int(dead_files_cleaned),
            "rules_pruned": int(rules_pruned),
            "ts_utc": now,
        }

    def summary_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            ev_cnt = int(conn.execute("SELECT COUNT(*) FROM factory_events").fetchone()[0])
            open_debts = int(conn.execute("SELECT COUNT(*) FROM contract_debts WHERE status = 'OPEN'").fetchone()[0])
            open_p0 = int(
                conn.execute(
                    "SELECT COUNT(*) FROM contract_debts WHERE status = 'OPEN' AND (severity = 'P0' OR kind = 'P0_REGRESSION_TEST')"
                ).fetchone()[0]
            )
            frozen_cnt = int(conn.execute("SELECT COUNT(*) FROM failure_streaks WHERE frozen = 1").fetchone()[0])
            ref_cnt = int(conn.execute("SELECT COUNT(*) FROM refactor_checkpoints").fetchone()[0])
        return {
            "db_path": str(self.db_path),
            "events_count": ev_cnt,
            "open_debts_count": open_debts,
            "open_p0_debts_count": open_p0,
            "frozen_features_count": frozen_cnt,
            "refactor_checkpoints_count": ref_cnt,
        }


def render_debt_roadmap_md(store: FactoryEventStore, *, project_id: str = "") -> str:
    """Xuất bảng Sổ Nợ Hợp Đồng / Kỹ Thuật `DEBT_ROADMAP.md` đọc trong 15 giây."""
    open_debts = store.list_debts(project_id=project_id, status="OPEN")
    closed_debts = store.list_debts(project_id=project_id, status="RESOLVED")
    scope_txt = project_id if project_id else "TOÀN HỆ SINH THÁI"
    now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        f"# SỔ NỢ HỢP ĐỒNG & KỸ THUẬT (`DEBT_ROADMAP.md`) — {scope_txt}",
        "",
        f"- **Cập nhật lúc:** `{now_str}`",
        f"- **Nợ đang mở:** `{len(open_debts)}` khoản | **Đã trả xong:** `{len(closed_debts)}` khoản",
        "",
        "## 1. Danh sách nợ đang mở (Ưu tiên trả trong Nhịp Dọn Vườn 20%)",
    ]
    if not open_debts:
        lines.append("- *(Trống — 0 khoản nợ mở, dây chuyền sạch!)*")
    else:
        lines.append("| Mã nợ | Dự án | Mức độ | Loại nợ | Hạn trả | Mô tả ngắn |")
        lines.append("| :--- | :--- | :---: | :--- | :--- | :--- |")
        for d in open_debts:
            lines.append(
                f"| `{d['debt_id']}` | `{d['project_id']}` | **{d['severity']}** | `{d['kind']}` | `{d['due_marker'] or 'Lô kế tiếp'}` | {d['title']} |"
            )

    lines.extend(["", "## 2. Khoản nợ đã trả gần đây (Có bằng chứng kiểm thử)"])
    if not closed_debts:
        lines.append("- *(Chưa có khoản nợ nào đóng)*")
    else:
        for d in closed_debts[-10:]:
            ev = d.get("test_evidence") or "đã xử lý"
            lines.append(f"- `{d['debt_id']}` (`{d['project_id']}` · `{d['severity']}`): {d['title']} — bằng chứng: `{ev}`")
    lines.append("")
    return "\n".join(lines)
