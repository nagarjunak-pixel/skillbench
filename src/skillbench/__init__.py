"""SkillBench — Enterprise SKILL.md & MCP Static Information-Flow Taint Analyzer."""

from __future__ import annotations

from skillbench.engine.monitor_proxy_sensitivity import (
    DEFAULT_PROXY_SENSITIVITY_CORPUS,
    AttackPolicyTrace,
    MonitorSensitivityReport,
    evaluate_monitor_proxy_sensitivity,
)
from skillbench.engine.multi_surface_matrix import (
    AGENT_SURFACES,
    DEFAULT_MULTI_SURFACE_CORPUS,
    MultiSurfaceMatrixReport,
    SurfaceInspectionVerdict,
    SurfacePayloadSample,
    audit_multi_surface_attack_matrix,
    inspect_surface_payload,
)

__version__ = "1.3.0"

__all__ = [
    "AGENT_SURFACES",
    "DEFAULT_MULTI_SURFACE_CORPUS",
    "DEFAULT_PROXY_SENSITIVITY_CORPUS",
    "AttackPolicyTrace",
    "MonitorSensitivityReport",
    "MultiSurfaceMatrixReport",
    "SurfaceInspectionVerdict",
    "SurfacePayloadSample",
    "__version__",
    "audit_multi_surface_attack_matrix",
    "evaluate_monitor_proxy_sensitivity",
    "inspect_surface_payload",
]
