"""Khối 1.4 — Bộ Biên Dịch Quy Tắc 4 Giỏ, Vệ Sinh Cắt Tỉa & Khóa Tự Học `SL-01..05` (Stdlib, MIT-Clean).

Triệt tiêu căn bệnh phình luật (`Rule Bloat`) và học xong bỏ quên:
  1. **Biên dịch 4 Giỏ (`compile_lesson_to_bucket`):**
     - Giỏ 1 (`BUCKET_1_MACHINE_LOCK`): Khóa bằng code/test/regex/AST (ưu tiên số 1, 0 dòng văn).
     - Giỏ 2 (`BUCKET_2_SCOPED_REMINDER`): Lời nhắc ngắn theo đúng mô-đun (`<= 20` từ, tối đa `4` dòng).
     - Giỏ 3 (`BUCKET_3_RUNTIME_PARAM`): Tham số JSON/cấu hình (ngưỡng số, cổng, timeout).
     - Giỏ 4 (`BUCKET_4_CHECKLIST_YESNO`): Câu hỏi Có/Không ở bước duyệt `check.md`.
  2. **Vệ Sinh Cắt Tỉa (*Subtractive Hygiene*):**
     - Kiểm trần `AGENTS.md <= 60` dòng (Nút #4), kho bài học `<= 45 KB`, bắt trùng dòng luật & bắt lẫn chữ Hán (CJK).
  3. **Khóa Tự Học Đóng Mặc Định (`SL-01..05`, Nút #5 = `soft_p0_hard`):**
     - Chặn cứng khi dự án còn lỗi `P0` ngoài thực tế chưa biến thành bài kiểm thử vĩnh viễn (`P0_REGRESSION_TEST`).
     - Lỗi nhỏ (`P1/P2`) báo nhắc gọn, không làm chậm tốc độ xưởng phần mềm.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from factory_kit.event_store import FactoryEventStore

CJK_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf]")

RULE_BUCKETS: dict[str, dict[str, Any]] = {
    "BUCKET_1_MACHINE_LOCK": {
        "priority": 1,
        "label_vi": "Giỏ 1: Khóa bằng máy (code / pytest / regex / AST)",
        "max_words": 0,
    },
    "BUCKET_2_SCOPED_REMINDER": {
        "priority": 2,
        "label_vi": "Giỏ 2: Lời nhắc ngắn theo mô-đun (<= 20 từ, tối đa 4 dòng)",
        "max_words": 20,
        "max_lines": 4,
    },
    "BUCKET_3_RUNTIME_PARAM": {
        "priority": 3,
        "label_vi": "Giỏ 3: Tham số cấu hình JSON (số / ngưỡng / cờ bật tắt)",
        "max_words": 30,
    },
    "BUCKET_4_CHECKLIST_YESNO": {
        "priority": 4,
        "label_vi": "Giỏ 4: Câu hỏi Có/Không tại phiếu check.md",
        "max_words": 24,
    },
}

_PARAM_HINTS = ("threshold", "timeout", "limit", "max_", "min_", "port", "ngưỡng", "trần", "tối đa", "giây", "ms")
_MACHINE_HINTS = (
    "assert",
    "pytest",
    "regex",
    "ast",
    "schema",
    "lint",
    "ruff",
    "mypy",
    "sql",
    "atomic",
    "utf-8",
    "cjk",
    "secret",
    "firewall",
    "kiểm thử",
    "tự động",
    "chặn cứng",
)
_CHECKLIST_HINTS = ("chụp ảnh", "duyệt", "cửa 1 chiều", "screenshot", "mobile", "desktop", "xác nhận", "ux")


def compile_lesson_to_bucket(
    lesson_text: str,
    *,
    automatable: bool | None = None,
    has_numeric_param: bool = False,
    target_module: str = "",
) -> dict[str, Any]:
    """Phân loại 1 bài học vào đúng 1 trong 4 Giỏ Quy Tắc & chặn văn bản dài dòng."""
    text = " ".join(lesson_text.strip().split())
    if not text:
        raise ValueError("lesson_text không được để trống.")
    words = text.split()
    word_count = len(words)
    low = text.lower()

    if automatable is True or (automatable is None and any(h in low for h in _MACHINE_HINTS)):
        bucket = "BUCKET_1_MACHINE_LOCK"
        action = "Viết 1 bài kiểm thử tự động hoặc kiểm tra AST/regex — KHÔNG chép thành văn vào AGENTS.md."
    elif has_numeric_param or any(h in low for h in _PARAM_HINTS):
        bucket = "BUCKET_3_RUNTIME_PARAM"
        action = "Chuyển thành khóa số trong tệp JSON cấu hình — KHÔNG viết đoạn giải thích dài."
    elif any(h in low for h in _CHECKLIST_HINTS):
        bucket = "BUCKET_4_CHECKLIST_YESNO"
        action = "Rút gọn thành 1 dòng câu hỏi Có/Không trong factory/check.md."
    else:
        bucket = "BUCKET_2_SCOPED_REMINDER"
        action = f"Đặt lời nhắc <= 20 từ tại mô-đun '{target_module or 'liên quan'}', tổng không quá 4 dòng."

    compressed = " ".join(words[:20])
    needs_trim = bucket == "BUCKET_2_SCOPED_REMINDER" and word_count > 20
    has_cjk = bool(CJK_RE.search(text))

    return {
        "ok": True,
        "bucket": bucket,
        "bucket_label": RULE_BUCKETS[bucket]["label_vi"],
        "priority": RULE_BUCKETS[bucket]["priority"],
        "word_count": word_count,
        "needs_trim": needs_trim,
        "has_cjk_bleed": has_cjk,
        "recommended_snippet": compressed if needs_trim else text,
        "recommended_action": action,
        "target_module": target_module.strip(),
    }


def audit_rule_hygiene(
    project_dir: Path,
    *,
    max_agents_lines: int = 60,
    legacy_agents_max_lines: int = 180,
    max_vault_kb: int = 45,
    strict_60_cap: bool = False,
) -> dict[str, Any]:
    """Kiểm toán vệ sinh cắt tỉa luật (AGENTS.md <= 60 dòng, kho bài học <= 45 KB, 0 trùng lặp, 0 CJK)."""
    project_dir = project_dir.resolve()
    violations: list[str] = []
    warnings: list[str] = []

    agents_path = project_dir / "AGENTS.md"
    context_path = project_dir / "CONTEXT.md"
    catalog = agents_path if agents_path.exists() else (context_path if context_path.exists() else None)
    catalog_lines = 0
    duplicate_rules: list[str] = []
    cjk_files: list[str] = []

    if catalog is not None:
        raw = catalog.read_text(encoding="utf-8-sig", errors="replace")
        lines = raw.splitlines()
        catalog_lines = len(lines)
        rel_cat = catalog.relative_to(project_dir).as_posix()
        if CJK_RE.search(raw):
            cjk_files.append(rel_cat)
            violations.append(f"CJK_BLEED: Phát hiện ký tự chữ Hán trong {rel_cat}.")
        if catalog_lines > legacy_agents_max_lines:
            violations.append(
                f"AGENTS_BLOAT_CRITICAL: {rel_cat} có {catalog_lines} dòng (vượt trần cứng {legacy_agents_max_lines})."
            )
        elif catalog_lines > max_agents_lines:
            msg = f"AGENTS_OVER_60: {rel_cat} có {catalog_lines} dòng (vượt chuẩn siêu gọn <= {max_agents_lines} dòng — cần cắt tỉa)."
            if strict_60_cap:
                violations.append(msg)
            else:
                warnings.append(msg)

        # Phát hiện trùng lặp dòng luật dài >= 25 ký tự
        seen: set[str] = set()
        for ln in lines:
            norm = " ".join(ln.strip().lower().split())
            if len(norm) >= 25 and norm.startswith(("-", "*", "1.", "2.", "3.", "4.", "5.")):
                if norm in seen:
                    duplicate_rules.append(ln.strip()[:100])
                seen.add(norm)
        if duplicate_rules:
            warnings.append(f"DUPLICATE_RULES: Phát hiện {len(duplicate_rules)} dòng luật trùng lặp trong {rel_cat}.")
    else:
        warnings.append("MISSING_CATALOG: Dự án chưa có AGENTS.md hoặc CONTEXT.md.")

    # Kiểm tra các tệp markdown trong factory/ tránh lẫn chữ Hán
    fac_dir = project_dir / "factory"
    if fac_dir.is_dir():
        for md in sorted(fac_dir.glob("*.md")):
            txt = md.read_text(encoding="utf-8-sig", errors="replace")
            if CJK_RE.search(txt):
                rel = md.relative_to(project_dir).as_posix()
                cjk_files.append(rel)
                violations.append(f"CJK_BLEED: Phát hiện ký tự chữ Hán trong {rel}.")

    # Kiểm tra dung lượng kho bài học (learning/ hoặc docs/*LESSON*/*ERROR*) <= 45 KB
    oversized_vaults: list[dict[str, Any]] = []
    max_bytes = int(max_vault_kb) * 1024
    learning_dir = project_dir / "learning"
    if learning_dir.is_dir():
        for lf in sorted(learning_dir.rglob("*.md")):
            sz = lf.stat().st_size
            if sz > max_bytes:
                oversized_vaults.append({"file": lf.relative_to(project_dir).as_posix(), "size_kb": round(sz / 1024, 1)})
    if oversized_vaults:
        warnings.append(
            f"LEARNING_VAULT_OVERSIZED: Có {len(oversized_vaults)} tệp bài học vượt trần {max_vault_kb} KB (cần cắt tỉa)."
        )

    return {
        "ok": True,
        "passed": len(violations) == 0,
        "catalog_file": catalog.relative_to(project_dir).as_posix() if catalog else None,
        "catalog_lines": catalog_lines,
        "meets_60_line_bar": catalog is not None and catalog_lines <= max_agents_lines,
        "duplicate_rules": duplicate_rules,
        "cjk_files": cjk_files,
        "oversized_vaults": oversized_vaults,
        "violations": violations,
        "warnings": warnings,
    }


def check_self_learning_guard(
    store: FactoryEventStore,
    *,
    project_id: str,
    mode: str = "soft_p0_hard",
) -> dict[str, Any]:
    """Khóa Tự Học Đóng Mặc Định (`SL-01..05` — Nút #5 mặc định `soft_p0_hard`).

    - `soft_p0_hard` (mặc định): Chặn cứng nếu còn bất kỳ lỗi P0 nào (`severity == 'P0'` hoặc `kind == 'P0_REGRESSION_TEST'`)
      đang ở trạng thái OPEN (chưa có bài test chống tái diễn); lỗi P1/P2 chỉ trả cảnh báo mềm.
    - `strict_all`: Chặn cứng mọi khoản nợ đang OPEN.
    - `advisory`: Chỉ cảnh báo, không chặn.
    """
    m = mode.strip().lower()
    open_debts = store.list_debts(project_id=project_id, status="OPEN")
    p0_open = [d for d in open_debts if d.get("severity") == "P0" or d.get("kind") == "P0_REGRESSION_TEST"]
    non_p0_open = [d for d in open_debts if d not in p0_open]

    blockers: list[str] = []
    warnings: list[str] = []

    if m == "strict_all":
        for d in open_debts:
            blockers.append(
                f"SL_GUARD_STRICT ({d['debt_id']} · {d['severity']}): Chưa đóng bài học/nợ '{d['title']}'."
            )
    elif m == "soft_p0_hard":
        for d in p0_open:
            blockers.append(
                f"SL_P0_REGRESSION_MISSING ({d['debt_id']}): Lỗi P0 '{d['title']}' chưa biến thành bài kiểm thử vĩnh viễn."
            )
        for d in non_p0_open:
            warnings.append(
                f"SL_SOFT_DEBT ({d['debt_id']} · {d['severity']}): Nhắc trả ở Nhịp Dọn Vườn 20% — {d['title']}."
            )
    else:
        for d in open_debts:
            warnings.append(f"SL_ADVISORY ({d['debt_id']} · {d['severity']}): {d['title']}.")

    return {
        "ok": True,
        "mode": m,
        "project_id": project_id,
        "passed": len(blockers) == 0,
        "open_p0_count": len(p0_open),
        "open_non_p0_count": len(non_p0_open),
        "blockers": blockers,
        "warnings": warnings,
    }
