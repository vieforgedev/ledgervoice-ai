"""Khối 1.5 — Thống Kê Bắt Trôi 8 Trụ (SPC CUSUM · Trọng Số Lỗi MQM/FMEA · Pareto — Stdlib, MIT-Clean).

Phát hiện sớm trượt dốc chất lượng trên chuỗi nhiều vòng chạy (không đợi app sập mới biết):
  1. **Trọng số MQM/FMEA:** `P0/Critical = 10`, `P1/Major = 3`, `P2/Minor = 1`, `Reverted = +15`.
  2. **Biểu đồ tích lũy 1 phía trên (`Upper Tabular CUSUM`):**
     `C_t^+ = max(0, C_{t-1}^+ + (z_t - k))` với `k = 0.5`, ngưỡng báo động `H = 2.5`.
     Theo dõi đồng thời: (a) chuỗi `actual_vs_est_ratio` (tỷ lệ thời gian thực/ước tính tăng dần),
     và (b) chuỗi điểm phạt lỗi có trọng số `MQM` trên từng vòng.
  3. **Phân loại Truy Lỗi Gốc 8 Trụ + Bảng Pareto:** Chỉ thẳng trụ nào đang gây ra nhiều thiệt hại nhất.
"""

from __future__ import annotations

import math
from typing import Any

MQM_SEVERITY_WEIGHTS: dict[str, int] = {
    "P0": 10,
    "CRITICAL": 10,
    "P1": 3,
    "MAJOR": 3,
    "P2": 1,
    "MINOR": 1,
    "REVERT_PENALTY": 15,
}

ROOT_CAUSE_PILLARS: dict[str, tuple[str, ...]] = {
    "P1_SPEC_SCOPE": ("spec", "scope", "đặc tả", "phạm vi", "lan man", "early_scope", "yêu cầu"),
    "P2_CONTEXT_MEMORY": ("context", "quên", "nhầm", "handoff", "bloat", "trùng", "cắt tỉa", "drift"),
    "P3_LOGIC_CODE": ("logic", "bug", "syntax", "type", "null", "exception", "crash", "tính sai", "vòng lặp"),
    "P4_TEST_BLIND_SPOT": ("test", "pytest", "coverage", "mutation", "ảo giác", "chập chờn", "flaky", "regression"),
    "P5_UI_MOBILE_VISUAL": ("ui", "ux", "mobile", "desktop", "overflow", "tràn viền", "css", "layout", "ảnh chụp"),
    "P6_SECURITY_FIREWALL": ("secret", "token", "key", "auth", "firewall", "tường lửa", "license", "bảo mật", "cjk"),
    "P7_ENV_RUNTIME_INFRA": ("port", "cdp", "docker", "timeout", "network", "mini pc", "sqlite", "ram", "gpu"),
    "P8_RELEASE_PACKAGING": ("build", "aab", "apk", "release", "đóng gói", "store", "deploy", "git", "revert"),
}


def classify_root_cause_pillar(text: str) -> str:
    """Ánh xạ mô tả lỗi vào đúng 1 trong 8 Trụ Truy Lỗi Gốc (tất định 0 token)."""
    low = str(text or "").lower()
    best_pillar = "P3_LOGIC_CODE"
    best_hits = 0
    for pillar, keywords in ROOT_CAUSE_PILLARS.items():
        hits = sum(1 for kw in keywords if kw in low)
        if hits > best_hits:
            best_hits = hits
            best_pillar = pillar
    return best_pillar


def _compute_upper_cusum(
    values: list[float],
    *,
    target_mean: float,
    target_std: float,
    k_sigma: float = 0.5,
    h_threshold: float = 2.5,
) -> dict[str, Any]:
    """Tính chuỗi Upper Tabular CUSUM chuẩn hóa theo độ lệch chuẩn mục tiêu."""
    if not values:
        return {
            "count": 0,
            "latest_cusum": 0.0,
            "max_cusum": 0.0,
            "h_threshold": h_threshold,
            "status": "STABLE",
            "alert_triggered": False,
        }

    sigma = max(float(target_std), 1e-6)
    c_pos = 0.0
    max_c = 0.0
    for val in values:
        z = (float(val) - float(target_mean)) / sigma
        c_pos = max(0.0, c_pos + z - float(k_sigma))
        if c_pos > max_c:
            max_c = c_pos

    if c_pos >= h_threshold:
        status = "OUT_OF_CONTROL"
    elif c_pos >= h_threshold * 0.7:
        status = "DRIFT_WARNING"
    else:
        status = "STABLE"

    return {
        "count": len(values),
        "latest_cusum": round(c_pos, 3),
        "max_cusum": round(max_c, 3),
        "h_threshold": round(float(h_threshold), 3),
        "status": status,
        "alert_triggered": status != "STABLE",
    }


def analyze_factory_spc(
    runs: list[dict[str, Any]],
    *,
    debts: list[dict[str, Any]] | None = None,
    k_sigma: float = 0.5,
    h_threshold: float = 2.5,
) -> dict[str, Any]:
    """Phân tích SPC CUSUM + Điểm thiệt hại MQM/FMEA + Pareto 8 Trụ trên chuỗi vòng Nhà Máy."""
    ratios: list[float] = []
    mqm_per_run: list[float] = []
    pillar_weights: dict[str, int] = {}
    total_mqm = 0

    for run in runs:
        manual = max(float(run.get("manual_est_minutes", 1.0)), 1e-6)
        actual = max(float(run.get("actual_factory_minutes", 0.0)), 0.0)
        ratios.append(actual / manual)

        defects = int(run.get("post_release_defects", 0))
        reverted = bool(run.get("reverted", False))
        passed = bool(run.get("check_md_passed", True))

        run_mqm = 0
        if not passed:
            run_mqm += MQM_SEVERITY_WEIGHTS["P1"]
        if defects > 0:
            run_mqm += defects * MQM_SEVERITY_WEIGHTS["P1"]
        if reverted:
            run_mqm += MQM_SEVERITY_WEIGHTS["REVERT_PENALTY"]

        mqm_per_run.append(float(run_mqm))
        total_mqm += run_mqm

        if run_mqm > 0:
            desc = f"{run.get('title', '')} {run.get('notes', '')}"
            pil = classify_root_cause_pillar(desc)
            pillar_weights[pil] = pillar_weights.get(pil, 0) + run_mqm

    for d in debts or []:
        if str(d.get("status", "OPEN")).upper() != "OPEN":
            continue
        sev = str(d.get("severity", "P1")).upper()
        w = MQM_SEVERITY_WEIGHTS.get(sev, 1)
        total_mqm += w
        pil = classify_root_cause_pillar(f"{d.get('kind', '')} {d.get('title', '')}")
        pillar_weights[pil] = pillar_weights.get(pil, 0) + w

    # Đường nền cho tỷ lệ thời gian thực/ước tính: nếu đủ >= 3 vòng dùng 3 vòng đầu làm chuẩn; mặc định 0.25 (nhanh 4x)
    if len(ratios) >= 3:
        base_slice = ratios[:3]
        base_mean = sum(base_slice) / len(base_slice)
        var = sum((x - base_mean) ** 2 for x in base_slice) / len(base_slice)
        base_std = max(math.sqrt(var), 0.10)
    else:
        base_mean = 0.25
        base_std = 0.10

    ratio_cusum = _compute_upper_cusum(
        ratios,
        target_mean=base_mean,
        target_std=base_std,
        k_sigma=k_sigma,
        h_threshold=h_threshold,
    )
    # Đường nền MQM: mục tiêu 0 lỗi mỗi vòng, sigma = 3.0 (1 lỗi P1)
    mqm_cusum = _compute_upper_cusum(
        mqm_per_run,
        target_mean=0.0,
        target_std=3.0,
        k_sigma=k_sigma,
        h_threshold=h_threshold,
    )

    if ratio_cusum["status"] == "OUT_OF_CONTROL" or mqm_cusum["status"] == "OUT_OF_CONTROL":
        overall_status = "OUT_OF_CONTROL"
    elif ratio_cusum["status"] == "DRIFT_WARNING" or mqm_cusum["status"] == "DRIFT_WARNING":
        overall_status = "DRIFT_WARNING"
    else:
        overall_status = "STABLE"

    pareto_sorted = sorted(pillar_weights.items(), key=lambda kv: (-kv[1], kv[0]))
    pareto_total = sum(w for _, w in pareto_sorted)
    pareto_top = [
        {
            "pillar": pil,
            "mqm_weight": w,
            "share_pct": round((w / pareto_total) * 100.0, 1) if pareto_total > 0 else 0.0,
        }
        for pil, w in pareto_sorted[:5]
    ]

    return {
        "ok": True,
        "overall_status": overall_status,
        "runs_analyzed": len(runs),
        "total_mqm_score": total_mqm,
        "ratio_cusum": ratio_cusum,
        "mqm_cusum": mqm_cusum,
        "pareto_8_pillars": pareto_top,
    }
