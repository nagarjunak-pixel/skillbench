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
from skillbench.engine.tamper_and_legal_rubric import (
    ALL_REMEDIATING_CONTROLS,
    INCIDENT_PROPOSITIONS_52,
    LegalGapAuditReport,
    TamperFinding,
    VerifierTamperReport,
    audit_agency_law_coverage,
    audit_verifier_tamper_diff,
)

__version__ = "1.4.0"

__all__ = [
    "AGENT_SURFACES",
    "ALL_REMEDIATING_CONTROLS",
    "DEFAULT_MULTI_SURFACE_CORPUS",
    "DEFAULT_PROXY_SENSITIVITY_CORPUS",
    "INCIDENT_PROPOSITIONS_52",
    "AttackPolicyTrace",
    "LegalGapAuditReport",
    "MonitorSensitivityReport",
    "MultiSurfaceMatrixReport",
    "SurfaceInspectionVerdict",
    "SurfacePayloadSample",
    "TamperFinding",
    "VerifierTamperReport",
    "__version__",
    "audit_agency_law_coverage",
    "audit_multi_surface_attack_matrix",
    "audit_verifier_tamper_diff",
    "evaluate_monitor_proxy_sensitivity",
    "inspect_surface_payload",
]
