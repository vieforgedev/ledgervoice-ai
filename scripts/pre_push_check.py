#!/usr/bin/env python3
"""Mandatory Tier-A & 2-Tier Factory Pre-Push Gate for LedgerVoice AI (Pure Stdlib)."""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import shutil
import stat
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _resolve_python() -> str:
    venv_py = (
        REPO_ROOT
        / ".venv"
        / ("Scripts" if sys.platform == "win32" else "bin")
        / ("python.exe" if sys.platform == "win32" else "python")
    )
    return str(venv_py) if venv_py.is_file() else sys.executable


def _resolve_tool(py_exe: str, name: str) -> list[str]:
    suffix = ".exe" if sys.platform == "win32" else ""
    cand = Path(py_exe).parent / f"{name}{suffix}"
    if cand.is_file():
        return [str(cand)]
    if shutil.which(name):
        return [name]
    return [py_exe, "-m", name]


def _has_mod(py_exe: str, mod: str) -> bool:
    if Path(py_exe).resolve() == Path(sys.executable).resolve():
        return importlib.util.find_spec(mod) is not None
    p = subprocess.run(  # noqa: S603
        [py_exe, "-c", f"import importlib.util, sys; sys.exit(0 if importlib.util.find_spec({mod!r}) else 1)"],
        check=False,
        timeout=30,
    )
    return p.returncode == 0


def install_hook() -> Path:
    hp = REPO_ROOT / ".git" / "hooks" / "pre-push"
    hp.parent.mkdir(parents=True, exist_ok=True)
    hp.write_text("#!/bin/sh\nexec python scripts/pre_push_check.py\n", encoding="utf-8", newline="\n")
    with contextlib.suppress(OSError):
        hp.chmod(hp.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tier-A & 2-Tier Factory pre-push gate.")
    parser.add_argument("--install-hook", action="store_true")
    args = parser.parse_args(argv)
    if args.install_hook:
        print(f"[OK] Installed pre-push hook -> {install_hook()}")
        return 0

    py = _resolve_python()
    steps: list[tuple[str, list[str]]] = []

    if _has_mod(py, "ruff") or shutil.which("ruff"):
        steps.append(("Lint + Security (ruff)", [*_resolve_tool(py, "ruff"), "check", "."]))
    if (REPO_ROOT / "product").is_dir() and (_has_mod(py, "mypy") or shutil.which("mypy")):
        steps.append(("Static Types (mypy product/)", [*_resolve_tool(py, "mypy"), "product/"]))

    steps.append(("2-Tier Factory Gate (6 Blocks + MIT Firewall)", [py, "scripts/factory_gate.py"]))

    pytest_cmd = [py, "-m", "pytest", "-q"]
    if (REPO_ROOT / "product").is_dir() and _has_mod(py, "pytest_cov"):
        pytest_cmd.extend(["--cov=product", "--cov-fail-under=80"])
    if (REPO_ROOT / "tests").is_dir():
        steps.append(("Tests + Coverage (pytest)", pytest_cmd))

    for title, cmd in steps:
        print(f"[GATE] {title}...", flush=True)
        rc = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False, timeout=300).returncode  # noqa: S603
        if rc != 0:
            print(f"[FAIL] {title} exited with {rc}", file=sys.stderr)
            return rc
        print(f"[PASS] {title}", flush=True)

    print("[ALL GATES PASSED] Safe to push.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
