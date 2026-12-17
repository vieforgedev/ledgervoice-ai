"""VieForge Federated 2-Tier Software Factory Kit (100% Python Stdlib, 0 Token, MIT-Clean).

Tách sạch khỏi thư mục điều phối trung tâm theo Phương án C (Khu Công Nghiệp 2 Tầng):
  - Khối 1.1 (`rolling_wave.py`): Quy hoạch Cuốn Chiếu (Tam Giác Trượt, Cấm đốt sớm, Nhịp dọn vườn 4-5 lát).
  - Khối 1.2 (`event_store.py`): Sổ Sự Kiện SQLite WAL (< 5ms) + Sổ Nợ Hợp Đồng & Kỹ Thuật (`DEBT_ROADMAP.md`).
  - Khối 1.3 (`freeze_guard.py`): Phanh Đóng Băng 3 Lần (`SRX-06` cho Code) + Bản Sao Lệnh & Phanh Tổng.
  - Khối 1.4 (`rule_hygiene.py`): Bộ Biên Dịch Quy Tắc 4 Giỏ + Vệ Sinh Cắt Tỉa (`AGENTS <= 60`) + Khóa Tự Học `SL-01..05`.
  - Khối 1.5 (`spc_monitor.py`): Thống Kê Bắt Trôi 8 Trụ (`SPC CUSUM` + Trọng số lỗi `MQM/FMEA` + Pareto).
  - Khối MIT (`mit_export.py`): Bộ kiểm tra tường lửa 0 rò rỉ nội bộ & đóng gói xuất sạch MIT.
"""

from __future__ import annotations

from factory_kit.event_store import FactoryEventStore, render_debt_roadmap_md
from factory_kit.freeze_guard import (
    FreezeGuardError,
    check_freeze_status,
    get_master_brake,
    record_feature_attempt,
    set_master_brake,
    unfreeze_with_root_cause,
)
from factory_kit.mit_export import export_mit_clean_kit, verify_mit_clean_package
from factory_kit.policy import (
    FACTORY_2TIER_DEFAULTS,
    WORKSHOP_CATALOG,
    Factory2TierPolicy,
    load_factory_policy,
)
from factory_kit.rolling_wave import audit_rolling_wave, build_rolling_wave_feature_list
from factory_kit.rule_hygiene import (
    RULE_BUCKETS,
    audit_rule_hygiene,
    check_self_learning_guard,
    compile_lesson_to_bucket,
)
from factory_kit.spc_monitor import (
    MQM_SEVERITY_WEIGHTS,
    ROOT_CAUSE_PILLARS,
    analyze_factory_spc,
    classify_root_cause_pillar,
)

__all__ = [
    "FACTORY_2TIER_DEFAULTS",
    "WORKSHOP_CATALOG",
    "Factory2TierPolicy",
    "load_factory_policy",
    "audit_rolling_wave",
    "build_rolling_wave_feature_list",
    "FactoryEventStore",
    "render_debt_roadmap_md",
    "FreezeGuardError",
    "check_freeze_status",
    "get_master_brake",
    "record_feature_attempt",
    "set_master_brake",
    "unfreeze_with_root_cause",
    "RULE_BUCKETS",
    "audit_rule_hygiene",
    "check_self_learning_guard",
    "compile_lesson_to_bucket",
    "MQM_SEVERITY_WEIGHTS",
    "ROOT_CAUSE_PILLARS",
    "analyze_factory_spc",
    "classify_root_cause_pillar",
    "verify_mit_clean_package",
    "export_mit_clean_kit",
]
