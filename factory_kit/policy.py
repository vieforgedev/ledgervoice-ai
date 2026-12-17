"""Chính Sách Khu Công Nghiệp 2 Tầng & 8 Nút Vặn Mặc Định (100% Python Stdlib, MIT-Clean)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FACTORY_2TIER_DEFAULTS: dict[str, Any] = {
    "schema_version": "2.0",
    "architecture_mode": "federated_2tier_method_c",
    "knob_1_placement": "shared_modular_factory_kit",
    "knob_2_rollout_wave1_strategy": "five_flagship_software_projects",
    "knob_3_freeze_streak_limit": 3,
    "knob_4_agents_max_lines": 60,
    "knob_4_legacy_agents_max_lines": 180,
    "knob_4_learning_vault_max_kb": 45,
    "knob_5_self_learning_mode": "soft_p0_hard",
    "knob_6_refactor_cadence_min": 4,
    "knob_6_refactor_cadence_max": 5,
    "knob_7_mit_core_export_enabled": True,
    "knob_8_impl_mode": "implanted_active",
    "rolling_wave_active_batch_min": 3,
    "rolling_wave_active_batch_max": 6,
    "spc_cusum_k_sigma": 0.5,
    "spc_cusum_h_threshold": 2.5,
    "lauren_tan_revert_bar_pct": 0.5,
}

WORKSHOP_CATALOG: dict[str, dict[str, Any]] = {
    "workshop_1_software": {
        "id": "workshop_1_software",
        "title": "Xưởng 1: Phần Mềm & Công Cụ Tự Động",
        "execution_model": "parallel_git_worktree_and_sandbox",
        "supreme_oracle": "deterministic_machine_and_independent_qa",
        "stages": 7,
        "ai_judge_veto_allowed": False,
    },
    "workshop_2_longform_narrative": {
        "id": "workshop_2_longform_narrative",
        "title": "Xưởng 2: Văn Chương Dài Kỳ",
        "execution_model": "strict_linear_chapter_sequence",
        "supreme_oracle": "deterministic_reflex_plus_split_critic_and_pairwise_swap",
        "stages": 5,
        "ai_judge_veto_allowed": False,
    },
    "workshop_3_media_audio": {
        "id": "workshop_3_media_audio",
        "title": "Xưởng 3: Phim & Âm Thanh",
        "execution_model": "exclusive_gpu_lock_with_continuity_ledger",
        "supreme_oracle": "anchor_continuity_plus_vlm_multi_judge",
        "stages": 5,
        "ai_judge_veto_allowed": False,
    },
    "workshop_4_marketing_funnel": {
        "id": "workshop_4_marketing_funnel",
        "title": "Xưởng 4: Bếp Marketing & Phễu Thu Tiền",
        "execution_model": "strict_tenant_isolation_raw_first_supply",
        "supreme_oracle": "fact_lock_plus_channel_branding_plus_owner_1tap",
        "stages": 4,
        "ai_judge_veto_allowed": False,
    },
}


@dataclass(frozen=True)
class Factory2TierPolicy:
    """Bản chụp bất biến 8 nút vặn đang hiệu lực của Nhà Máy 2 Tầng."""

    architecture_mode: str = "federated_2tier_method_c"
    freeze_streak_limit: int = 3
    agents_max_lines: int = 60
    legacy_agents_max_lines: int = 180
    learning_vault_max_kb: int = 45
    self_learning_mode: str = "soft_p0_hard"
    refactor_cadence_min: int = 4
    refactor_cadence_max: int = 5
    mit_core_export_enabled: bool = True
    rolling_wave_active_batch_min: int = 3
    rolling_wave_active_batch_max: int = 6
    spc_cusum_k_sigma: float = 0.5
    spc_cusum_h_threshold: float = 2.5
    lauren_tan_revert_bar_pct: float = 0.5
    rollout_wave1_projects: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "architecture_mode": self.architecture_mode,
            "freeze_streak_limit": self.freeze_streak_limit,
            "agents_max_lines": self.agents_max_lines,
            "legacy_agents_max_lines": self.legacy_agents_max_lines,
            "learning_vault_max_kb": self.learning_vault_max_kb,
            "self_learning_mode": self.self_learning_mode,
            "refactor_cadence_min": self.refactor_cadence_min,
            "refactor_cadence_max": self.refactor_cadence_max,
            "mit_core_export_enabled": self.mit_core_export_enabled,
            "rolling_wave_active_batch_min": self.rolling_wave_active_batch_min,
            "rolling_wave_active_batch_max": self.rolling_wave_active_batch_max,
            "spc_cusum_k_sigma": self.spc_cusum_k_sigma,
            "spc_cusum_h_threshold": self.spc_cusum_h_threshold,
            "lauren_tan_revert_bar_pct": self.lauren_tan_revert_bar_pct,
            "rollout_wave1_projects": list(self.rollout_wave1_projects),
        }


def load_factory_policy(policy_path: Path | None = None) -> Factory2TierPolicy:
    """Đọc chính sách 8 nút từ tệp JSON (hoặc trả đúng bộ mặc định chuẩn nếu chưa có tệp)."""
    raw: dict[str, Any] = dict(FACTORY_2TIER_DEFAULTS)
    wave1: list[str] = []
    if policy_path is not None and policy_path.exists():
        loaded = json.loads(policy_path.read_text(encoding="utf-8-sig"))
        if isinstance(loaded, dict):
            knobs = loaded.get("knobs") if isinstance(loaded.get("knobs"), dict) else loaded
            raw.update(knobs)
            w1 = loaded.get("rollout_wave1_projects")
            if isinstance(w1, list):
                wave1 = [str(x).strip() for x in w1 if str(x).strip()]

    return Factory2TierPolicy(
        architecture_mode=str(raw.get("architecture_mode", "federated_2tier_method_c")),
        freeze_streak_limit=max(1, int(raw.get("knob_3_freeze_streak_limit", 3))),
        agents_max_lines=max(20, int(raw.get("knob_4_agents_max_lines", 60))),
        legacy_agents_max_lines=max(60, int(raw.get("knob_4_legacy_agents_max_lines", 180))),
        learning_vault_max_kb=max(10, int(raw.get("knob_4_learning_vault_max_kb", 45))),
        self_learning_mode=str(raw.get("knob_5_self_learning_mode", "soft_p0_hard")),
        refactor_cadence_min=max(1, int(raw.get("knob_6_refactor_cadence_min", 4))),
        refactor_cadence_max=max(2, int(raw.get("knob_6_refactor_cadence_max", 5))),
        mit_core_export_enabled=bool(raw.get("knob_7_mit_core_export_enabled", True)),
        rolling_wave_active_batch_min=max(1, int(raw.get("rolling_wave_active_batch_min", 3))),
        rolling_wave_active_batch_max=max(3, int(raw.get("rolling_wave_active_batch_max", 6))),
        spc_cusum_k_sigma=float(raw.get("spc_cusum_k_sigma", 0.5)),
        spc_cusum_h_threshold=float(raw.get("spc_cusum_h_threshold", 2.5)),
        lauren_tan_revert_bar_pct=float(raw.get("lauren_tan_revert_bar_pct", 0.5)),
        rollout_wave1_projects=tuple(wave1),
    )
