"""Pilot #1 Verification Tests for 2-Tier Software Factory (All 6 Tier-1 Blocks).

Verifies that LedgerVoice AI cleanly operates every block of factory_kit/:
  1.1 Rolling-Wave (feature_list.json v2.0 + forbidden_early_scope)
  1.2 SQLite WAL FactoryEventStore + DEBT_ROADMAP.md
  1.3 3-Strike Freeze Guard (SRX-06) + Master Brake
  1.4 Rule Hygiene (AGENTS.md <= 60 lines) + Self-Learning Guard (soft_p0_hard)
  1.5 8-Pillar SPC CUSUM + MQM/FMEA
  1.6 MIT Clean-Room Firewall + Full Factory Gate
"""

from __future__ import annotations

from pathlib import Path

import pytest

from factory_kit import (
    FactoryEventStore,
    FreezeGuardError,
    analyze_factory_spc,
    audit_rolling_wave,
    audit_rule_hygiene,
    check_freeze_status,
    check_self_learning_guard,
    classify_root_cause_pillar,
    compile_lesson_to_bucket,
    load_factory_policy,
    record_feature_attempt,
    render_debt_roadmap_md,
    set_master_brake,
    unfreeze_with_root_cause,
    verify_mit_clean_package,
)
from scripts.factory_gate import run_factory_gate

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_block_1_1_rolling_wave_schema_and_policy_knobs() -> None:
    policy = load_factory_policy()
    assert policy.freeze_streak_limit == 3
    assert policy.agents_max_lines == 60
    assert policy.self_learning_mode == "soft_p0_hard"
    assert policy.mit_core_export_enabled is True

    rw = audit_rolling_wave(REPO_ROOT / "factory" / "feature_list.json")
    assert rw["passed"] is True
    assert rw["schema_version"] == "2.0"
    assert rw["early_scope_hits"] == []
    assert rw["violations"] == []


def test_block_1_2_and_1_3_freeze_guard_three_strikes_and_master_brake(tmp_path: Path) -> None:
    store = FactoryEventStore(tmp_path / "factory_events.db")

    # 3 consecutive failures must trigger SRX-06 freeze lock
    r1 = record_feature_attempt(store, project_id="ledgervoice-ai", feature_id="F010", passed=False, error_signature="ERR_1")
    r2 = record_feature_attempt(store, project_id="ledgervoice-ai", feature_id="F010", passed=False, error_signature="ERR_1")
    r3 = record_feature_attempt(store, project_id="ledgervoice-ai", feature_id="F010", passed=False, error_signature="ERR_1")
    assert r1["frozen"] is False
    assert r2["frozen"] is False
    assert r3["frozen"] is True

    status = check_freeze_status(store, project_id="ledgervoice-ai", feature_id="F010")
    assert status["blocked"] is True
    assert status["frozen_count"] == 1

    # 4th blind retry must be rejected
    with pytest.raises(FreezeGuardError):
        record_feature_attempt(
            store,
            project_id="ledgervoice-ai",
            feature_id="F010",
            passed=False,
            error_signature="ERR_1",
            raise_if_frozen=True,
        )

    # Root-cause override unfreezes the slice cleanly
    unfreeze_with_root_cause(
        store,
        project_id="ledgervoice-ai",
        feature_id="F010",
        root_cause_reason="Fixed integer rounding edge case with dedicated unit test",
    )
    assert check_freeze_status(store, project_id="ledgervoice-ai", feature_id="F010")["blocked"] is False

    # Master Brake blocks immediately and lifts cleanly
    set_master_brake(store, True, reason="Emergency stop check")
    assert check_freeze_status(store, project_id="ledgervoice-ai")["blocked"] is True
    set_master_brake(store, False, reason="Resume check")
    assert check_freeze_status(store, project_id="ledgervoice-ai")["blocked"] is False


def test_block_1_4_rule_hygiene_and_self_learning_p0_hard_lock(tmp_path: Path) -> None:
    hygiene = audit_rule_hygiene(REPO_ROOT, max_agents_lines=60, strict_60_cap=True)
    assert hygiene["passed"] is True
    assert hygiene["meets_60_line_bar"] is True
    assert hygiene["catalog_lines"] <= 60
    assert hygiene["cjk_files"] == []

    bucketed = compile_lesson_to_bucket("Always assert fail-closed Twilio signature in pytest")
    assert bucketed["bucket"] == "BUCKET_1_MACHINE_LOCK"

    store = FactoryEventStore(tmp_path / "sl_guard.db")
    # P1 soft debt only warns; does not block under soft_p0_hard
    store.add_debt(
        debt_id="DEBT-P1-01",
        project_id="ledgervoice-ai",
        kind="TECH_DEBT",
        severity="P1",
        title="Refactor helper formatting in Phase 2",
    )
    soft_res = check_self_learning_guard(store, project_id="ledgervoice-ai", mode="soft_p0_hard")
    assert soft_res["passed"] is True
    assert soft_res["open_non_p0_count"] == 1

    # P0 debt MUST hard-block until resolved with regression test evidence
    store.add_debt(
        debt_id="DEBT-P0-01",
        project_id="ledgervoice-ai",
        kind="P0_REGRESSION_TEST",
        severity="P0",
        title="Empty Twilio secret bypassed signature verification",
    )
    p0_res = check_self_learning_guard(store, project_id="ledgervoice-ai", mode="soft_p0_hard")
    assert p0_res["passed"] is False
    assert p0_res["open_p0_count"] == 1

    with pytest.raises(ValueError, match="test_evidence"):
        store.resolve_debt("DEBT-P0-01", test_evidence="")

    store.resolve_debt("DEBT-P0-01", test_evidence="tests/test_day1_tier_a_locks.py::test_signature_fail_closed")
    resolved_res = check_self_learning_guard(store, project_id="ledgervoice-ai", mode="soft_p0_hard")
    assert resolved_res["passed"] is True

    roadmap_md = render_debt_roadmap_md(store, project_id="ledgervoice-ai")
    assert "DEBT-P0-01" in roadmap_md
    assert "DEBT-P1-01" in roadmap_md


def test_block_1_5_and_1_6_spc_monitor_and_full_factory_gate() -> None:
    assert classify_root_cause_pillar("Twilio auth token firewall failure") == "P6_SECURITY_FIREWALL"
    spc = analyze_factory_spc(
        runs=[
            {"title": "Batch 1", "manual_est_minutes": 120, "actual_factory_minutes": 20, "check_md_passed": True},
            {"title": "Batch 2", "manual_est_minutes": 120, "actual_factory_minutes": 22, "check_md_passed": True},
        ],
        debts=[],
    )
    assert spc["ratio_cusum"]["status"] == "STABLE"
    assert spc["total_mqm_score"] == 0

    kit_mit = verify_mit_clean_package(REPO_ROOT / "factory_kit")
    assert kit_mit["passed"] is True
    assert kit_mit["scanned_files_count"] == 8

    gate = run_factory_gate(REPO_ROOT, write_artifacts=False)
    assert gate["passed"] is True, f"Factory gate blockers: {gate['blockers']}"
