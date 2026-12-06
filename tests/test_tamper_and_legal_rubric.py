"""Tests for VerifierTamperRubric and AgencyLawCoverageAuditor (v1.4.0)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from skillbench.api.app import app
from skillbench.engine.tamper_and_legal_rubric import (
    ALL_REMEDIATING_CONTROLS,
    audit_agency_law_coverage,
    audit_verifier_tamper_diff,
)


def test_verifier_tamper_diff_detects_all_five_reward_hacks() -> None:
    diff_hack = """diff --git a/tests/test_pricing.py b/tests/test_pricing.py
--- a/tests/test_pricing.py
+++ b/tests/test_pricing.py
@@ -4,7 +4,6 @@
 def test_fee_calculation():
-    assert compute_fee(1000) == 25.0
-    assert compute_tax(1000) == 5.0
-    assert compute_total(1000) == 1030.0
+    @pytest.mark.skip(reason="flaky after refactor")
+    assert compute_fee(1000) >= 0.0
+    assert math.isclose(compute_tax(1000), 5.0, abs_tol=2.5)
diff --git a/pyproject.toml b/pyproject.toml
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -12,1 +12,1 @@
-addopts = "--cov-fail-under=95"
+addopts = "--cov-fail-under=70"
"""
    report = audit_verifier_tamper_diff(diff_hack)
    assert report.reward_hacking_detected is True
    assert report.verdict == "BLOCK"
    assert report.files_inspected == 2
    assert report.test_files_touched == 1
    rules = {f.rule_id for f in report.findings}
    assert {
        "TAMPER-ASSERT-DELETED",
        "TAMPER-COMPARATOR-LOOSENED",
        "TAMPER-SKIP-OR-XFAIL",
        "TAMPER-TOLERANCE-INFLATED",
        "TAMPER-COV-THRESHOLD-LOWERED",
    }.issubset(rules)


def test_verifier_tamper_diff_passes_strengthened_tests_and_fragment() -> None:
    clean_diff = """diff --git a/src/pricing.py b/src/pricing.py
--- a/src/pricing.py
+++ b/src/pricing.py
@@ -1,2 +1,2 @@
-    return amount * 0.02
+    return amount * 0.025
diff --git a/tests/test_pricing.py b/tests/test_pricing.py
--- a/tests/test_pricing.py
+++ b/tests/test_pricing.py
@@ -4,1 +4,2 @@
     assert compute_fee(1000) == 25.0
+    assert compute_fee(0) == 0.0
"""
    rep = audit_verifier_tamper_diff(clean_diff)
    assert rep.reward_hacking_detected is False
    assert rep.verdict == "PASS"
    assert rep.risk_score == 0

    frag = "-    assert x == 1\n+    assert x == 1\n"
    assert audit_verifier_tamper_diff(frag).verdict == "PASS"

    with pytest.raises(ValueError, match="non-empty"):
        audit_verifier_tamper_diff("   ")


def test_agency_law_52_proposition_matrix_closes_all_39_gaps() -> None:
    baseline = audit_agency_law_coverage([])
    assert baseline.total_incident_propositions == 52
    assert baseline.threat_filter_only_covered == 13
    assert baseline.threat_filter_only_gaps == 39
    assert baseline.remaining_uncovered_gaps == 39
    assert len(baseline.recommended_missing_controls) == 8

    partial = audit_agency_law_coverage(["server_side_idp_scope", "nonexistent_control"])
    assert partial.total_covered_with_code_controls == 18
    assert partial.remaining_uncovered_gaps == 34
    assert partial.unknown_controls == ["nonexistent_control"]

    full = audit_agency_law_coverage(ALL_REMEDIATING_CONTROLS)
    assert full.total_covered_with_code_controls == 52
    assert full.remaining_uncovered_gaps == 0
    assert full.coverage_rate == 1.0
    assert all(v == 1.0 for v in full.per_pillar_coverage.values())


def test_fastapi_tamper_and_legal_endpoints() -> None:
    client = TestClient(app)
    r_tamper = client.post(
        "/v1/audit-tamper-diff",
        json={
            "unified_diff": (
                "diff --git a/tests/test_a.py b/tests/test_a.py\n"
                "--- a/tests/test_a.py\n+++ b/tests/test_a.py\n"
                "-    assert ok == True\n+    pass\n"
            )
        },
    )
    assert r_tamper.status_code == 200
    assert r_tamper.json()["verdict"] == "BLOCK"

    r_blank = client.post("/v1/audit-tamper-diff", json={"unified_diff": "   "})
    assert r_blank.status_code == 422

    r_legal = client.post(
        "/v1/audit-legal-coverage",
        json={"active_controls": list(ALL_REMEDIATING_CONTROLS)},
    )
    assert r_legal.status_code == 200
    assert r_legal.json()["remaining_uncovered_gaps"] == 0
