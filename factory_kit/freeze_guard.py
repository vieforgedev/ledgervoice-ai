"""Khối 1.3 — Phanh Đóng Băng 3 Lần (`SRX-06` cho Code) + 2 Van An Toàn (100% Python Stdlib, MIT-Clean).

Ngăn AI rơi vào vòng lặp sửa mù làm nát code xung quanh:
  - Rớt cùng 1 lát cắt `limit` lần liên tiếp (mặc định Nút #3 = `3` lần) -> KÉO PHANH ĐÓNG BĂNG (`frozen = True`).
  - Từ chối mọi lần sửa mù tiếp theo (lần 4+) cho tới khi có **Van 1: Bản Sao Lệnh** (`unfreeze_with_root_cause`
    kèm lý do nguyên nhân gốc tối thiểu 12 ký tự).
  - Kèm **Van 2: Phanh Tổng** (`set_master_brake`) cho phép Chủ nhân dừng/mở tức thì toàn bộ chuyền sản xuất.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from factory_kit.event_store import FactoryEventStore


class FreezeGuardError(RuntimeError):
    """Ném ra khi lát cắt đang bị Đóng Băng hoặc Phanh Tổng đang bật."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def set_master_brake(store: FactoryEventStore, enabled: bool, *, reason: str = "") -> dict[str, Any]:
    """Van An Toàn #2 — Phanh Tổng: bật/tắt dừng khẩn cấp toàn dây chuyền."""
    flag = "ON" if enabled else "OFF"
    store.set_meta("master_brake_state", flag)
    store.set_meta("master_brake_reason", reason.strip())
    store.append_event(
        project_id="ALL",
        stage="tier_1_reflex",
        event_type="MASTER_BRAKE_TOGGLED",
        severity="P0" if enabled else "INFO",
        status=flag,
        payload={"enabled": bool(enabled), "reason": reason.strip()},
    )
    return {"enabled": bool(enabled), "state": flag, "reason": reason.strip()}


def get_master_brake(store: FactoryEventStore) -> dict[str, Any]:
    state = store.get_meta("master_brake_state", "OFF").upper()
    reason = store.get_meta("master_brake_reason", "")
    return {"enabled": state == "ON", "state": state, "reason": reason}


def check_freeze_status(
    store: FactoryEventStore,
    *,
    project_id: str = "",
    feature_id: str = "",
) -> dict[str, Any]:
    """Kiểm tra trạng thái Phanh Tổng & danh sách lát cắt đang bị Đóng Băng."""
    brake = get_master_brake(store)
    pid = project_id.strip()
    fid = feature_id.strip()
    with store._connect() as conn:
        if pid and fid:
            rows = conn.execute(
                "SELECT * FROM failure_streaks WHERE frozen = 1 AND project_id = ? AND feature_id = ? ORDER BY updated_at_utc DESC",
                (pid, fid),
            ).fetchall()
        elif pid:
            rows = conn.execute(
                "SELECT * FROM failure_streaks WHERE frozen = 1 AND project_id = ? ORDER BY updated_at_utc DESC",
                (pid,),
            ).fetchall()
        elif fid:
            rows = conn.execute(
                "SELECT * FROM failure_streaks WHERE frozen = 1 AND feature_id = ? ORDER BY updated_at_utc DESC",
                (fid,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM failure_streaks WHERE frozen = 1 ORDER BY updated_at_utc DESC"
            ).fetchall()
    frozen_items = [dict(r) for r in rows]
    blocked = bool(brake["enabled"]) or len(frozen_items) > 0
    return {
        "ok": True,
        "blocked": blocked,
        "master_brake": brake,
        "frozen_count": len(frozen_items),
        "frozen_items": frozen_items,
    }


def record_feature_attempt(
    store: FactoryEventStore,
    *,
    project_id: str,
    feature_id: str,
    passed: bool,
    error_signature: str = "",
    detail: str = "",
    freeze_limit: int = 3,
    raise_if_frozen: bool = False,
) -> dict[str, Any]:
    """Ghi nhận 1 lượt chạy kiểm thử cho lát cắt dọc; tự khóa cứng ở lần rớt thứ `freeze_limit`."""
    pid = project_id.strip() or "unknown"
    fid = feature_id.strip() or "F001"
    limit = max(1, int(freeze_limit))
    now = _utc_now()

    brake = get_master_brake(store)
    if brake["enabled"]:
        res_brake = {
            "ok": False,
            "project_id": pid,
            "feature_id": fid,
            "blocked_by_master_brake": True,
            "frozen": True,
            "action": "MASTER_BRAKE_ACTIVE",
            "reason": brake["reason"] or "Phanh Tổng đang bật — chờ Chủ nhân mở lại.",
        }
        if raise_if_frozen:
            raise FreezeGuardError(res_brake["reason"])
        return res_brake

    with store._connect() as conn:
        row = conn.execute(
            "SELECT * FROM failure_streaks WHERE project_id = ? AND feature_id = ?",
            (pid, fid),
        ).fetchone()
        cur = dict(row) if row is not None else None

        if cur is not None and int(cur["frozen"]) == 1:
            msg = (
                f"FREEZE_LOCK_ACTIVE ({pid}/{fid}): Đã rớt {cur['consecutive_fails']} lần liên tiếp "
                f"(lỗi: {cur['error_signature'] or 'chưa gắn nhãn'}). Cấm sửa mù — cần mổ nguyên nhân gốc & gọi Bản Sao Lệnh."
            )
            if raise_if_frozen:
                raise FreezeGuardError(msg)
            return {
                "ok": False,
                "project_id": pid,
                "feature_id": fid,
                "passed": False,
                "consecutive_fails": int(cur["consecutive_fails"]),
                "freeze_limit": limit,
                "frozen": True,
                "already_frozen": True,
                "action": "BLOCK_BLIND_RETRY",
                "reason": msg,
            }

        if passed:
            conn.execute(
                """
                INSERT INTO failure_streaks(
                    project_id, feature_id, error_signature, consecutive_fails,
                    frozen, frozen_at_utc, override_reason, last_error_detail, updated_at_utc
                ) VALUES (?, ?, '', 0, 0, '', '', '', ?)
                ON CONFLICT(project_id, feature_id) DO UPDATE SET
                    error_signature='',
                    consecutive_fails=0,
                    frozen=0,
                    frozen_at_utc='',
                    last_error_detail='',
                    updated_at_utc=excluded.updated_at_utc
                """,
                (pid, fid, now),
            )
            passed_branch = True
        else:
            passed_branch = False
            prev_fails = int(cur["consecutive_fails"]) if cur is not None else 0
            new_fails = prev_fails + 1
            now_frozen = 1 if new_fails >= limit else 0
            frozen_ts = now if now_frozen else ""
            sig = error_signature.strip() or (cur["error_signature"] if cur else "unspecified_error")

            conn.execute(
                """
                INSERT INTO failure_streaks(
                    project_id, feature_id, error_signature, consecutive_fails,
                    frozen, frozen_at_utc, override_reason, last_error_detail, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?)
                ON CONFLICT(project_id, feature_id) DO UPDATE SET
                    error_signature=excluded.error_signature,
                    consecutive_fails=excluded.consecutive_fails,
                    frozen=excluded.frozen,
                    frozen_at_utc=excluded.frozen_at_utc,
                    last_error_detail=excluded.last_error_detail,
                    updated_at_utc=excluded.updated_at_utc
                """,
                (pid, fid, sig, new_fails, now_frozen, frozen_ts, detail.strip()[:400], now),
            )

    if passed_branch:
        store.append_event(
            project_id=pid,
            stage="stage_3",
            event_type="ATTEMPT_PASS",
            feature_id=fid,
            severity="INFO",
            status="PASS",
            payload={"detail": detail.strip()},
        )
        return {
            "ok": True,
            "project_id": pid,
            "feature_id": fid,
            "passed": True,
            "consecutive_fails": 0,
            "freeze_limit": limit,
            "frozen": False,
            "already_frozen": False,
            "action": "CONTINUE",
        }

    store.append_event(
        project_id=pid,
        stage="stage_3",
        event_type="FREEZE_TRIGGERED" if now_frozen else "ATTEMPT_FAIL",
        feature_id=fid,
        severity="P0" if now_frozen else "P1",
        status="FROZEN" if now_frozen else "FAIL",
        payload={
            "consecutive_fails": new_fails,
            "freeze_limit": limit,
            "error_signature": sig,
            "detail": detail.strip()[:400],
        },
    )
    return {
        "ok": True,
        "project_id": pid,
        "feature_id": fid,
        "passed": False,
        "consecutive_fails": new_fails,
        "freeze_limit": limit,
        "frozen": bool(now_frozen),
        "already_frozen": False,
        "error_signature": sig,
        "action": "STOP_AND_ROOT_CAUSE" if now_frozen else "RETRY_ALLOWED",
    }


def unfreeze_with_root_cause(
    store: FactoryEventStore,
    *,
    project_id: str,
    feature_id: str,
    root_cause_reason: str,
    approver: str = "owner",
) -> dict[str, Any]:
    """Van An Toàn #1 — Bản Sao Lệnh: mở khóa lát cắt sau khi ghi rõ nguyên nhân gốc."""
    pid = project_id.strip()
    fid = feature_id.strip()
    reason = root_cause_reason.strip()
    if len(reason) < 12:
        raise ValueError("Bản Sao Lệnh mở khóa phải ghi rõ nguyên nhân gốc tối thiểu 12 ký tự.")
    now = _utc_now()
    with store._connect() as conn:
        row = conn.execute(
            "SELECT * FROM failure_streaks WHERE project_id = ? AND feature_id = ?",
            (pid, fid),
        ).fetchone()
        if row is None:
            raise KeyError(f"Không tìm thấy bản ghi đóng băng cho '{pid}/{fid}'.")
        conn.execute(
            """
            UPDATE failure_streaks
            SET consecutive_fails = 0,
                frozen = 0,
                frozen_at_utc = '',
                override_reason = ?,
                updated_at_utc = ?
            WHERE project_id = ? AND feature_id = ?
            """,
            (f"[{approver.strip() or 'owner'}] {reason}", now, pid, fid),
        )
    store.append_event(
        project_id=pid,
        stage="stage_3",
        event_type="FREEZE_RELEASED_ORDER_COPY",
        feature_id=fid,
        severity="INFO",
        status="UNFROZEN",
        payload={"approver": approver.strip() or "owner", "root_cause_reason": reason},
    )
    return {
        "ok": True,
        "project_id": pid,
        "feature_id": fid,
        "frozen": False,
        "approver": approver.strip() or "owner",
        "root_cause_reason": reason,
    }
