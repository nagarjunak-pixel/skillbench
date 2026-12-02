"""SkillBench — Enterprise SKILL.md & MCP Static Information-Flow Taint Analyzer."""

from __future__ import annotations

from skillbench.engine.monitor_proxy_sensitivity import (
    DEFAULT_PROXY_SENSITIVITY_CORPUS,
    AttackPolicyTrace,
    MonitorSensitivityReport,
    evaluate_monitor_proxy_sensitivity,
)

__version__ = "1.2.0"

__all__ = [
    "DEFAULT_PROXY_SENSITIVITY_CORPUS",
    "AttackPolicyTrace",
    "MonitorSensitivityReport",
    "__version__",
    "evaluate_monitor_proxy_sensitivity",
]
