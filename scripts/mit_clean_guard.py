#!/usr/bin/env python3
"""MIT Clean-Room Firewall & Stdlib-Core Architecture Guard (100% Python Stdlib).

Scans the public repository before any push to guarantee:
  - MIT LICENSE file exists at repository root
  - Zero hardcoded local OS paths, personal emails, secret tokens, or CJK bleed
  - Every module in product/core/ imports Python standard library or product.core.* only
  - factory_kit/ passes verify_mit_clean_package with 0 violations
  - factory/feature_list.json v2.0 passes Rolling-Wave constraints
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from factory_kit.mit_export import verify_mit_clean_package  # noqa: E402
from factory_kit.rolling_wave import audit_rolling_wave  # noqa: E402

SCANNED_SUFFIXES = frozenset({".py", ".md", ".json", ".toml", ".yml", ".yaml", ".html", ".css", ".js"})
SKIP_DIRS = frozenset({".git", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "htmlcov"})

ABS_LOCAL_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\(?:Users|Windows|Program Files|Workspaces)|/Users/[A-Za-z0-9._-]+/)",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SECRET_TOKEN_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,})"
)
CJK_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf]")
ALLOWED_PLACEHOLDER_EMAILS = frozenset({"local@example.invalid", "user@example.com"})
FORBIDDEN_INTERNAL_FILES = frozenset({"CONTROL_TOWER_INBOX.json", "CONTROL_TOWER_ARCHIVE.json"})


def _iter_repo_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() in SCANNED_SUFFIXES:
            files.append(path)
    return files


def verify_stdlib_core(core_dir: Path) -> list[dict[str, str]]:
    """Verify every module under product/core/ imports only stdlib or product.* modules."""
    violations: list[dict[str, str]] = []
    stdlib_names = set(getattr(sys, "stdlib_module_names", set()))
    if not core_dir.is_dir():
        return [{"file": "product/core", "kind": "MISSING_CORE_DIR", "detail": "Missing product/core directory"}]

    for py_file in sorted(core_dir.rglob("*.py")):
        if "__pycache__" in py_file.parts:
            continue
        rel = py_file.relative_to(core_dir.parent.parent).as_posix()
        tree = ast.parse(py_file.read_text(encoding="utf-8-sig"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top != "product" and top not in stdlib_names:
                        violations.append(
                            {"file": rel, "kind": "NON_STDLIB_CORE_IMPORT", "detail": f"External import '{top}'"}
                        )
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                if top != "product" and top not in stdlib_names:
                    violations.append(
                        {"file": rel, "kind": "NON_STDLIB_CORE_IMPORT", "detail": f"External import '{top}'"}
                    )
    return violations


def scan_repository(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Run full MIT clean-room scan across the repository."""
    root = Path(repo_root).resolve()
    violations: list[dict[str, str]] = []

    license_file = root / "LICENSE"
    if not license_file.is_file() or "MIT License" not in license_file.read_text(encoding="utf-8", errors="replace"):
        violations.append({"file": "LICENSE", "kind": "MISSING_MIT_LICENSE", "detail": "Root MIT LICENSE required"})

    for forbidden_name in FORBIDDEN_INTERNAL_FILES:
        if (root / forbidden_name).exists():
            violations.append(
                {"file": forbidden_name, "kind": "FORBIDDEN_INTERNAL_FILE", "detail": "Internal relay file in MIT repo"}
            )

    scanned = _iter_repo_files(root)
    for fpath in scanned:
        rel = fpath.relative_to(root).as_posix()
        txt = fpath.read_text(encoding="utf-8-sig", errors="replace")
        is_scanner = fpath.name in {"mit_clean_guard.py", "mit_export.py"}

        if not is_scanner and ABS_LOCAL_PATH_RE.search(txt):
            violations.append({"file": rel, "kind": "HARDCODED_LOCAL_PATH", "detail": "Contains local OS path"})
        for email in EMAIL_RE.findall(txt):
            if email.lower() not in ALLOWED_PLACEHOLDER_EMAILS:
                violations.append({"file": rel, "kind": "PERSONAL_EMAIL", "detail": f"Contains email: {email}"})
        if not is_scanner and SECRET_TOKEN_RE.search(txt):
            violations.append({"file": rel, "kind": "SECRET_TOKEN", "detail": "Contains secret-like token"})
        if CJK_RE.search(txt):
            violations.append({"file": rel, "kind": "CJK_BLEED", "detail": "Contains CJK characters"})

    violations.extend(verify_stdlib_core(root / "product" / "core"))

    kit_audit = verify_mit_clean_package(root / "factory_kit")
    if not kit_audit.get("passed"):
        for item in kit_audit.get("violations", []):
            violations.append(
                {
                    "file": f"factory_kit/{item.get('file', '')}",
                    "kind": str(item.get("kind", "FACTORY_KIT_MIT_FAIL")),
                    "detail": str(item.get("detail", "")),
                }
            )

    rw = audit_rolling_wave(root / "factory" / "feature_list.json")
    if not rw.get("passed"):
        for v in rw.get("violations", []):
            violations.append({"file": "factory/feature_list.json", "kind": "ROLLING_WAVE", "detail": str(v)})

    return {
        "ok": True,
        "passed": len(violations) == 0,
        "scanned_files_count": len(scanned),
        "violations_count": len(violations),
        "violations": violations,
    }


def main() -> int:
    report = scan_repository(REPO_ROOT)
    if not report["passed"]:
        print(json.dumps(report, indent=2), file=sys.stderr)
        return 1
    print(f"[PASS] MIT Clean-Room Guard: {report['scanned_files_count']} files scanned, 0 violations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
