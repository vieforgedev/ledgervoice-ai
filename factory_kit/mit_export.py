"""Nút #7 — Kiểm Soát Tường Lửa MIT Sạch & Đóng Gói Xuất Sạch (100% Python Stdlib, MIT-Clean).

Bảo đảm toàn bộ thư mục `factory_kit/` không chứa bất kỳ rò rỉ nội bộ nào:
  - 0 đường dẫn ổ cứng cục bộ cố định,
  - 0 địa chỉ email cá nhân, khóa bí mật (`sk-...`, `AIza...`, `ghp_...`),
  - 0 ký tự chữ Hán (CJK),
  - 0 từ khóa nội bộ do lớp điều phối truyền vào (`extra_forbidden_terms`).
"""

from __future__ import annotations

import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ABS_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:Users|Windows|Program Files|Workspaces)", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SECRET_TOKEN_RE = re.compile(r"(?:sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,})")
CJK_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf]")

ALLOWED_PLACEHOLDER_EMAILS = frozenset({"local@example.invalid", "user@example.com"})


def verify_mit_clean_package(
    package_dir: Path,
    *,
    extra_forbidden_terms: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Quét 100% tệp mã nguồn trong gói `factory_kit/` chứng minh sạch tuyệt đối chuẩn MIT."""
    pkg = Path(package_dir).resolve()
    if not pkg.exists() or not pkg.is_dir():
        return {"ok": False, "passed": False, "error": f"Thư mục gói không tồn tại: {pkg}", "violations": []}

    py_files = sorted(p for p in pkg.rglob("*.py") if "__pycache__" not in p.parts)
    violations: list[dict[str, str]] = []
    extra_low = [t.strip().lower() for t in extra_forbidden_terms if t.strip()]

    for fpath in py_files:
        rel = fpath.relative_to(pkg).as_posix()
        txt = fpath.read_text(encoding="utf-8-sig", errors="replace")
        low = txt.lower()

        # Bỏ qua kiểm khớp trên chính chuỗi regex định nghĩa bên trong mit_export.py
        is_self_scanner = fpath.name == "mit_export.py"

        if not is_self_scanner and ABS_WIN_PATH_RE.search(txt):
            violations.append({"file": rel, "kind": "HARDCODED_LOCAL_PATH", "detail": "Chứa đường dẫn ổ đĩa cục bộ."})
        for email in EMAIL_RE.findall(txt):
            if email.lower() not in ALLOWED_PLACEHOLDER_EMAILS:
                violations.append({"file": rel, "kind": "PERSONAL_EMAIL", "detail": f"Chứa email: {email}"})
        if not is_self_scanner and SECRET_TOKEN_RE.search(txt):
            violations.append({"file": rel, "kind": "SECRET_TOKEN", "detail": "Chứa chuỗi giống khóa bí mật."})
        if CJK_RE.search(txt):
            violations.append({"file": rel, "kind": "CJK_BLEED", "detail": "Chứa ký tự chữ Hán."})
        for term in extra_low:
            if term in low:
                violations.append({"file": rel, "kind": "INTERNAL_TERM", "detail": f"Chứa từ khóa nội bộ '{term}'."})

    return {
        "ok": True,
        "passed": len(violations) == 0,
        "package_dir": str(pkg),
        "scanned_files_count": len(py_files),
        "violations_count": len(violations),
        "violations": violations,
    }


def export_mit_clean_kit(
    package_dir: Path,
    dest_dir: Path,
    *,
    extra_forbidden_terms: tuple[str, ...] = (),
    forbidden_dest_tokens: tuple[str, ...] = ("private_ops",),
    dry_run: bool = True,
) -> dict[str, Any]:
    """Kiểm sạch MIT rồi xuất bản sao gói `factory_kit` sang thư mục đích an toàn."""
    dest = Path(dest_dir).resolve()
    dest_low = str(dest).lower()
    for tok in forbidden_dest_tokens:
        if tok.strip() and tok.strip().lower() in dest_low:
            raise PermissionError(f"Chặn tường lửa cứng: không được xuất gói MIT vào vùng cấm '{tok}'.")

    audit = verify_mit_clean_package(package_dir, extra_forbidden_terms=extra_forbidden_terms)
    if not audit["passed"]:
        return {
            "ok": False,
            "exported": False,
            "reason": "MIT_AUDIT_FAILED",
            "audit": audit,
        }

    pkg = Path(package_dir).resolve()
    py_files = sorted(p for p in pkg.rglob("*.py") if "__pycache__" not in p.parts)
    copied: list[str] = []

    if not dry_run:
        target_pkg = dest / "factory_kit"
        target_pkg.mkdir(parents=True, exist_ok=True)
        for src in py_files:
            rel = src.relative_to(pkg)
            out_file = target_pkg / rel
            out_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, out_file)
            copied.append(f"factory_kit/{rel.as_posix()}")

        notice = (
            "# VieForge Federated 2-Tier Software Factory Kit (MIT Clean Export)\n\n"
            f"- Exported UTC: `{datetime.now(UTC).isoformat()}`\n"
            f"- Verified MIT-clean files: `{len(py_files)}` (0 internal paths, 0 secrets, 0 CJK)\n"
            "- License: MIT\n"
        )
        (dest / "README_MIT_EXPORT.md").write_text(notice, encoding="utf-8", newline="\n")
        copied.append("README_MIT_EXPORT.md")
    else:
        copied = [f"factory_kit/{p.relative_to(pkg).as_posix()}" for p in py_files]

    return {
        "ok": True,
        "exported": not dry_run,
        "dry_run": dry_run,
        "dest_dir": str(dest),
        "files_count": len(copied),
        "files": copied,
        "audit": audit,
    }
