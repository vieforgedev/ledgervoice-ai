"""Khối 1.1 — Quy Hoạch Cuốn Chiếu (Tam Giác Trượt · Cấm Đốt Sớm · Nhịp Dọn Vườn 20%).

100% Python Stdlib, 0 Token, tương thích ngược hoàn toàn với `feature_list.json` v1.0 & v2.0:
  - Phóng to 10/10 chỉ đúng 1 lô việc gần nhất (`active_batch`: 3-6 lát cắt), chặn bẫy Thác Nước AI.
  - Khóa `forbidden_early_scope` (*Cấm làm sớm*): tự động bắt khi lát cắt đang mở đụng vào hạng mục cấm làm sớm.
  - Theo dõi `completed_since_last_refactor`: bật cờ nhắc/dừng tái cấu trúc khi chạm Nhịp Dọn Vườn (`4-5` lát cắt).
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DONE_STATUSES = frozenset({"passing", "pass", "done", "completed"})
ACTIVE_STATUSES = frozenset({"pending", "in_progress", "todo", "active"})


def _norm_tokens(text: str) -> set[str]:
    cleaned = re.sub(r"[^\w\s]", " ", text.lower(), flags=re.UNICODE)
    return {t for t in cleaned.split() if len(t) >= 3}


def build_rolling_wave_feature_list(
    project_name: str,
    *,
    batch_id: str = "BATCH_01",
    features: list[dict[str, Any]] | None = None,
    horizon_backlog: list[dict[str, str]] | None = None,
    forbidden_early_scope: list[str] | None = None,
) -> dict[str, Any]:
    """Tạo khuôn `feature_list.json` chuẩn v2.0 (Tam Giác Trượt + Cấm đốt sớm + Nhịp dọn vườn)."""
    default_features = features or [
        {
            "id": "F001",
            "title": "Khung nền khởi chạy & bài kiểm thử khói đầu tiên",
            "status": "pending",
            "batch": batch_id,
            "verification_cmd": "pytest -q",
            "evidence_path": "",
            "notes": "Thay thế/bổ sung 3-6 lát cắt dọc thật của lô đầu tiên sau khi chốt SPEC_1_PAGE.md",
        }
    ]
    return {
        "schema_version": "2.0",
        "project": project_name,
        "updated_at_utc": datetime.now(UTC).isoformat(),
        "rule": (
            "Tam Giác Trượt 10/10: mỗi lô chỉ phóng to 3-6 lát cắt dọc sắp làm; "
            "mỗi ca AI chỉ chọn đúng 1 lát (pending -> passing); xong 4-5 lát dành 1 lượt dọn vườn 20%."
        ),
        "active_batch": {
            "batch_id": batch_id,
            "zoom_level": "10/10",
            "max_active_pending": 6,
            "completed_since_last_refactor": 0,
            "last_refactor_at_utc": "",
        },
        "horizon_backlog": horizon_backlog
        or [
            {
                "horizon": "next_month_7_10",
                "summary": "Ghi tên khối tính năng tháng sau (chỉ khung 7/10, chưa chia lát sớm).",
            }
        ],
        "forbidden_early_scope": forbidden_early_scope or [],
        "features": default_features,
    }


def _check_early_scope_collision(feature_text: str, forbidden_items: list[str]) -> list[str]:
    """Bắt vi phạm Cấm làm sớm theo khớp chuỗi trực tiếp hoặc trùng >= 2 từ khóa thực chất."""
    ft_low = feature_text.lower()
    ft_tokens = _norm_tokens(feature_text)
    hits: list[str] = []
    for raw_forb in forbidden_items:
        forb = str(raw_forb or "").strip()
        if not forb:
            continue
        forb_low = forb.lower()
        if forb_low in ft_low:
            hits.append(forb)
            continue
        forb_tokens = _norm_tokens(forb)
        if len(forb_tokens) >= 2 and len(forb_tokens & ft_tokens) >= max(2, len(forb_tokens) - 1):
            hits.append(forb)
    return hits


def audit_rolling_wave(
    feature_list_path: Path,
    *,
    max_active_pending: int = 6,
    refactor_cadence_min: int = 4,
    refactor_cadence_max: int = 5,
) -> dict[str, Any]:
    """Kiểm toán Quy hoạch Cuốn Chiếu trên `feature_list.json` (tương thích cả v1.0 & v2.0)."""
    if not feature_list_path.exists() or not feature_list_path.is_file():
        return {
            "ok": False,
            "passed": False,
            "exists": False,
            "violations": ["MISSING_FEATURE_LIST: Không tìm thấy tệp feature_list.json."],
            "warnings": [],
            "refactor_due": False,
        }

    try:
        data = json.loads(feature_list_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return {
            "ok": False,
            "passed": False,
            "exists": True,
            "violations": [f"INVALID_JSON: Không đọc được feature_list.json ({exc})."],
            "warnings": [],
            "refactor_due": False,
        }

    if not isinstance(data, dict) or not isinstance(data.get("features"), list):
        return {
            "ok": False,
            "passed": False,
            "exists": True,
            "violations": ["INVALID_SCHEMA: feature_list.json phải có mảng 'features'."],
            "warnings": [],
            "refactor_due": False,
        }

    features = [f for f in data.get("features", []) if isinstance(f, dict)]
    schema_ver = str(data.get("schema_version") or "1.0")
    active_batch = data.get("active_batch") if isinstance(data.get("active_batch"), dict) else {}
    forbidden_raw = data.get("forbidden_early_scope")
    forbidden_scope = [str(x).strip() for x in forbidden_raw if str(x).strip()] if isinstance(forbidden_raw, list) else []

    passing_feats = [f for f in features if str(f.get("status", "")).lower() in DONE_STATUSES]
    pending_feats = [f for f in features if str(f.get("status", "")).lower() not in DONE_STATUSES]

    violations: list[str] = []
    warnings: list[str] = []

    if len(features) == 0:
        violations.append("EMPTY_FEATURES: feature_list.json chưa có lát cắt dọc nào.")

    # 1. Kiểm tra xung đột Cấm làm sớm (chỉ kiểm trên các lát cắt đang mở hoặc đang làm)
    early_scope_hits: list[dict[str, Any]] = []
    for feat in pending_feats:
        fid = str(feat.get("id") or "?")
        text = f"{feat.get('title', '')} {feat.get('notes', '')}"
        hits = _check_early_scope_collision(text, forbidden_scope)
        if hits:
            early_scope_hits.append({"feature_id": fid, "matched_forbidden": hits})
            violations.append(
                f"FORBIDDEN_EARLY_SCOPE ({fid}): Đụng vùng cấm làm sớm ({', '.join(hits)})."
            )

    # 2. Kiểm tra độ rộng lô đang mở (Tam Giác Trượt: chỉ mở 3-6 lát cắt cùng lúc)
    batch_cap = int(active_batch.get("max_active_pending", max_active_pending))
    if len(pending_feats) > batch_cap:
        warnings.append(
            f"WATERFALL_OVERLOAD: Đang mở {len(pending_feats)} lát cắt chờ cùng lúc (vượt trần cuốn chiếu {batch_cap} lát)."
        )

    # 3. Kiểm tra Nhịp Dọn Vườn / Tái Cấu Trúc 20% (Nút #6: 4-5 lát cắt)
    if "completed_since_last_refactor" in active_batch:
        completed_since = int(active_batch.get("completed_since_last_refactor", 0))
    else:
        completed_since = len(passing_feats)

    refactor_due = completed_since >= refactor_cadence_min
    refactor_overdue = completed_since > refactor_cadence_max
    if refactor_overdue:
        warnings.append(
            f"REFACTOR_OVERDUE: Đã hoàn thành {completed_since} lát cắt chưa dọn vườn/tái cấu trúc (vượt nhịp {refactor_cadence_min}-{refactor_cadence_max} lát)."
        )
    elif refactor_due:
        warnings.append(
            f"REFACTOR_DUE: Đã hoàn thành {completed_since} lát cắt — đến lượt chạy 1 vòng dọn vườn & cắt tỉa luật (20%)."
        )

    if schema_ver == "1.0":
        warnings.append("SCHEMA_V1_LEGACY: Đang dùng feature_list v1.0 (khuyên nâng lên v2.0 để khóa forbidden_early_scope).")

    return {
        "ok": True,
        "passed": len(violations) == 0,
        "exists": True,
        "schema_version": schema_ver,
        "total_features": len(features),
        "passing_count": len(passing_feats),
        "pending_count": len(pending_feats),
        "completed_since_last_refactor": completed_since,
        "refactor_due": refactor_due,
        "refactor_overdue": refactor_overdue,
        "forbidden_early_scope_count": len(forbidden_scope),
        "early_scope_hits": early_scope_hits,
        "violations": violations,
        "warnings": warnings,
    }
