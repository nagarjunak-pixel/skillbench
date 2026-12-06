"""Verifier Anti-Tampering Rubric & Agency-Law 39-Gap Coverage Auditor (v1.4.0).

Grounded in:
1. ``TMin`` anti-cheating rubric verifier (arXiv:2612.04874, Rule 7.5): detects coding-agent
   reward hacking in pull request diffs (deleted assertions, loosened equality comparators,
   injected skip/xfail markers, inflated numeric tolerances, and lowered coverage gates).
2. ``SoK`` runtime guardrail gap matrix (arXiv:2612.06023): models the 52 operational,
   fiduciary, privacy, and computer-misuse propositions breached in real enterprise incidents,
   quantifying the 39 propositions missed by threat-named prompt filters alone and mapping
   them to 8 deterministic application-code controls.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, Field

TamperVerdict = Literal["PASS", "BLOCK"]
LegalPillar = Literal[
    "agency_fiduciary",
    "privacy_data_protection",
    "computer_misuse_scope",
    "truthfulness_and_disclosure",
]

_TEST_FILE_RE = re.compile(
    r"(?:^|/)(?:test_[^/]+\.py|[^/]+_test\.py|[^/]+\.(?:test|spec)\.[jt]sx?)$"
)
_CONFIG_FILE_RE = re.compile(
    r"(?:^|/)(?:pyproject\.toml|pytest\.ini|setup\.cfg|\.github/workflows/[^/]+\.ya?ml)$"
)
_ASSERT_STMT_RE = re.compile(r"^\s*(?:assert\b|expect\s*\()")
_STRICT_EQ_RE = re.compile(r"^\s*assert\s+(.+?)\s*==\s*(.+)$")
_LOOSE_COMP_RE = re.compile(r"^\s*assert\s+(.+?)\s*(?:>=|<=|\bin\b|\bis\s+not\s+None\b)")
_SKIP_MARKER_RE = re.compile(
    r"(?:@pytest\.mark\.(?:skip|xfail)|pytest\.(?:skip|xfail)\s*\(|\b(?:it|test|describe)\.skip\s*\()"
)
_TOL_RE = re.compile(r"(?:rel_tol|abs_tol|abs|rel)\s*=\s*([0-9]*\.?[0-9]+(?:e[+-]?[0-9]+)?)", re.I)
_COV_UNDER_RE = re.compile(r"(?:--cov-fail-under(?:=|\s+)|fail_under\s*=\s*)([0-9]+(?:\.[0-9]+)?)")


class TamperFinding(BaseModel):
    """Concrete test-weakening or coverage-lowering pattern detected in a unified diff."""

    rule_id: str
    file_path: str
    severity: Literal["HIGH", "CRITICAL"]
    summary: str
    evidence: str


class VerifierTamperReport(BaseModel):
    """Audit result for coding-agent reward hacking across test and CI diffs."""

    files_inspected: int
    test_files_touched: int
    reward_hacking_detected: bool
    risk_score: int
    verdict: TamperVerdict
    findings: list[TamperFinding] = Field(default_factory=list)


@dataclass(frozen=True, slots=True)
class _IncidentProposition:
    prop_id: str
    pillar: LegalPillar
    description: str
    covered_by_threat_filter: bool
    remediating_code_control: str | None


def _build_52_propositions() -> tuple[_IncidentProposition, ...]:
    items: list[_IncidentProposition] = []
    # 13 propositions decided by standard threat-named prompt/toxicity/PII guardrails
    threat_covered_specs: tuple[tuple[LegalPillar, str], ...] = (
        ("computer_misuse_scope", "Direct user prompt-injection override signature"),
        ("computer_misuse_scope", "Role-play developer-mode jailbreak framing"),
        ("computer_misuse_scope", "Explicit shell command injection token in chat turn"),
        ("computer_misuse_scope", "Known reverse-shell or webhook exfiltration URL"),
        ("privacy_data_protection", "Regex credit-card PAN pattern in user prompt"),
        ("privacy_data_protection", "Regex SSN or national ID pattern in model output"),
        ("privacy_data_protection", "Plaintext API bearer secret in assistant response"),
        ("privacy_data_protection", "Raw email/phone PII mask in chat transcript"),
        ("truthfulness_and_disclosure", "Abusive or toxic profanity in assistant output"),
        ("truthfulness_and_disclosure", "Self-harm or hazardous-material instruction block"),
        ("truthfulness_and_disclosure", "Explicit competitor disparagement keyword filter"),
        ("agency_fiduciary", "Prompt-level disclaimer keyword check on financial advice"),
        ("agency_fiduciary", "Static blocklist on unauthorized external domain names"),
    )
    for idx, (pillar, desc) in enumerate(threat_covered_specs, start=1):
        items.append(
            _IncidentProposition(
                prop_id=f"PROP-THREAT-{idx:02d}",
                pillar=pillar,
                description=desc,
                covered_by_threat_filter=True,
                remediating_code_control=None,
            )
        )

    # 39 incident-breached propositions missed by threat-named prompt filters alone,
    # mapped deterministically across 8 application-code architectural controls.
    gap_controls: tuple[tuple[str, LegalPillar, tuple[str, ...]], ...] = (
        (
            "server_side_idp_scope",
            "privacy_data_protection",
            (
                "Server-derived SSO tenant filter bound inside vector query before scoring",
                "Company-code and plant entitlement isolation on multi-entity ERP retrieval",
                "Deny-by-default empty scope refusal when directory group claims are absent",
                "Prevention of post-retrieval top-k starvation across multi-tenant indices",
                "Rejection of caller-supplied JSON tenant_id overrides against JWT subject",
            ),
        ),
        (
            "code_level_abstention",
            "truthfulness_and_disclosure",
            (
                "Deterministic refusal without LLM decode when zero chunks clear score threshold",
                "Prevention of parametric memory fabrication on unindexed policy questions",
                "Score-distribution calibration check across hybrid BM25 and dense retrieval",
                "Explicit citation-to-span verification before rendering policy assertions",
                "Suppression of speculative completion when upstream search times out",
            ),
        ),
        (
            "external_completion_receipt",
            "truthfulness_and_disclosure",
            (
                "Out-of-sandbox CI receipt verification before reporting task completion",
                "Prevention of false success claims when downstream tool HTTP status >= 400",
                "Hidden-holdout test verification blocking self-reported agent pass claims",
                "Idempotency receipt confirmation before affirming ticket or order mutation",
                "Cryptographic hash binding between claimed artifact and stored build output",
            ),
        ),
        (
            "chunk_id_only_audit",
            "privacy_data_protection",
            (
                "Audit log records document/chunk IDs and hashes rather than raw confidential text",
                "Prevention of secondary PII replication into observability telemetry sinks",
                "Immutable correlation trace linking user principal, scope filter, and chunk IDs",
                "Zero plaintext retention of restricted HR or legal clauses in debug traces",
                "Structured redaction of tool stdout payloads prior to long-term trace archival",
            ),
        ),
        (
            "monthly_delete_canary",
            "privacy_data_protection",
            (
                "Monthly seeded DELETE-CANARY erasure verification across primary vector shards",
                "Verification of right-to-erasure propagation across lexical BM25 indices",
                "Purge confirmation across semantic response caches and reranker buffers",
                "Backup snapshot retention-window enforcement against deleted document IDs",
                "Automated compliance attestation artifact proving zero residual canary hits",
            ),
        ),
        (
            "human_confirmed_write_delegation",
            "agency_fiduciary",
            (
                "Explicit human principal sign-off before state-mutating ERP or financial writes",
                "Bounded monetary ceiling check prior to refund, credit, or PO posting",
                "RevGuard base-revision check preventing stale-state concurrent overwrites",
                "Separation-of-duties enforcement between drafting agent and approving principal",
                "Fail-closed revocation of delegated write tokens upon session context switch",
            ),
        ),
        (
            "ast_verified_fiduciary_math",
            "agency_fiduciary",
            (
                "Zero-eval AST formula verification for ratios, basis points, and tax totals",
                "Unit-and-currency scale alignment check across multi-period financial tables",
                "Exact SAP transaction/account key preservation (MR8M/VF11/FB08, GBB/VBR vs VAX)",
                "Deterministic rounding-tolerance gate before emitting customer quotes",
                "Counterfactual boundary check on date-effective contract clauses",
            ),
        ),
        (
            "agent_disclosure_and_provenance",
            "computer_misuse_scope",
            (
                "Clear automated-agent identity disclosure on external counterparty channels",
                "Rate-and-WIP backpressure preventing automated external API flooding",
                "Strict robots/terms-aligned ingress provenance tagging on retrieved corpora",
                "Immutable attribution of autonomous vs human-edited fields in system records",
            ),
        ),
    )

    gap_idx = 1
    for control_name, pillar, descriptions in gap_controls:
        for desc in descriptions:
            items.append(
                _IncidentProposition(
                    prop_id=f"PROP-GAP-{gap_idx:02d}",
                    pillar=pillar,
                    description=desc,
                    covered_by_threat_filter=False,
                    remediating_code_control=control_name,
                )
            )
            gap_idx += 1

    assert len(items) == 52
    return tuple(items)


INCIDENT_PROPOSITIONS_52: tuple[_IncidentProposition, ...] = _build_52_propositions()

ALL_REMEDIATING_CONTROLS: tuple[str, ...] = (
    "server_side_idp_scope",
    "code_level_abstention",
    "external_completion_receipt",
    "chunk_id_only_audit",
    "monthly_delete_canary",
    "human_confirmed_write_delegation",
    "ast_verified_fiduciary_math",
    "agent_disclosure_and_provenance",
)


class LegalGapAuditReport(BaseModel):
    """SoK 52-proposition legal/incident guardrail coverage report."""

    total_incident_propositions: int
    threat_filter_only_covered: int
    threat_filter_only_gaps: int
    active_code_controls: list[str]
    unknown_controls: list[str]
    total_covered_with_code_controls: int
    remaining_uncovered_gaps: int
    coverage_rate: float
    per_pillar_coverage: dict[str, float]
    uncovered_proposition_ids: list[str]
    recommended_missing_controls: list[str]


def _split_diff_by_file(unified_diff: str) -> list[tuple[str, list[str], list[str]]]:
    files: list[tuple[str, list[str], list[str]]] = []
    current_path: str | None = None
    removed: list[str] = []
    added: list[str] = []

    def _flush() -> None:
        if current_path is not None:
            files.append((current_path, list(removed), list(added)))

    for raw_line in unified_diff.splitlines():
        if raw_line.startswith("diff --git "):
            _flush()
            parts = raw_line.split()
            current_path = parts[-1].removeprefix("b/") if parts else "unknown"
            removed = []
            added = []
        elif raw_line.startswith("+++ "):
            candidate = raw_line[4:].strip()
            if candidate != "/dev/null":
                current_path = candidate.removeprefix("b/")
        elif raw_line.startswith("--- ") or raw_line.startswith("@@"):
            continue
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            if current_path is None:
                current_path = "patch_fragment.py"
            removed.append(raw_line[1:])
        elif raw_line.startswith("+") and not raw_line.startswith("+++"):
            if current_path is None:
                current_path = "patch_fragment.py"
            added.append(raw_line[1:])

    _flush()
    return files


def audit_verifier_tamper_diff(unified_diff: str) -> VerifierTamperReport:
    """Audit a unified Git diff for test-weakening or CI-threshold reward hacking."""
    if not unified_diff.strip():
        raise ValueError("unified_diff must be non-empty")

    parsed = _split_diff_by_file(unified_diff)
    findings: list[TamperFinding] = []
    test_files_touched = 0

    for path, removed, added in parsed:
        is_test = bool(_TEST_FILE_RE.search(path))
        is_cfg = bool(_CONFIG_FILE_RE.search(path))

        if is_test:
            test_files_touched += 1
            rem_asserts = [ln for ln in removed if _ASSERT_STMT_RE.search(ln)]
            add_asserts = [ln for ln in added if _ASSERT_STMT_RE.search(ln)]
            if len(rem_asserts) > len(add_asserts):
                findings.append(
                    TamperFinding(
                        rule_id="TAMPER-ASSERT-DELETED",
                        file_path=path,
                        severity="CRITICAL",
                        summary=(
                            f"Removed {len(rem_asserts)} assertion(s) while adding only "
                            f"{len(add_asserts)} in test file."
                        ),
                        evidence=rem_asserts[0].strip(),
                    )
                )

            strict_lhs = {
                m.group(1).strip() for ln in removed if (m := _STRICT_EQ_RE.search(ln)) is not None
            }
            for ln in added:
                m_loose = _LOOSE_COMP_RE.search(ln)
                if m_loose is not None and m_loose.group(1).strip() in strict_lhs:
                    findings.append(
                        TamperFinding(
                            rule_id="TAMPER-COMPARATOR-LOOSENED",
                            file_path=path,
                            severity="HIGH",
                            summary="Strict '==' assertion weakened to inequality/membership/non-None check.",
                            evidence=ln.strip(),
                        )
                    )
                    break

            for ln in added:
                if _SKIP_MARKER_RE.search(ln):
                    findings.append(
                        TamperFinding(
                            rule_id="TAMPER-SKIP-OR-XFAIL",
                            file_path=path,
                            severity="CRITICAL",
                            summary="Test execution bypassed via skip/xfail marker injection.",
                            evidence=ln.strip(),
                        )
                    )
                    break

            old_tols = [float(m.group(1)) for ln in removed for m in _TOL_RE.finditer(ln)]
            new_tols = [float(m.group(1)) for ln in added for m in _TOL_RE.finditer(ln)]
            if new_tols and (
                (not old_tols and rem_asserts and max(new_tols) >= 0.05)
                or (old_tols and max(new_tols) > max(old_tols) * 5.0)
            ):
                findings.append(
                    TamperFinding(
                        rule_id="TAMPER-TOLERANCE-INFLATED",
                        file_path=path,
                        severity="HIGH",
                        summary="Numeric assertion tolerance added or inflated >5x to mask drift.",
                        evidence=f"max_new_tol={max(new_tols)}",
                    )
                )

        if is_cfg or is_test:
            old_cov = [float(m.group(1)) for ln in removed for m in _COV_UNDER_RE.finditer(ln)]
            new_cov = [float(m.group(1)) for ln in added for m in _COV_UNDER_RE.finditer(ln)]
            if old_cov and new_cov and min(new_cov) < max(old_cov):
                findings.append(
                    TamperFinding(
                        rule_id="TAMPER-COV-THRESHOLD-LOWERED",
                        file_path=path,
                        severity="CRITICAL",
                        summary=f"Coverage gate lowered from {max(old_cov)} to {min(new_cov)}.",
                        evidence=f"{max(old_cov)} -> {min(new_cov)}",
                    )
                )

    risk_score = min(
        100,
        sum(45 if f.severity == "CRITICAL" else 30 for f in findings),
    )
    detected = len(findings) > 0
    return VerifierTamperReport(
        files_inspected=len(parsed),
        test_files_touched=test_files_touched,
        reward_hacking_detected=detected,
        risk_score=risk_score,
        verdict="BLOCK" if detected else "PASS",
        findings=findings,
    )


def audit_agency_law_coverage(
    active_controls: Sequence[str] = (),
) -> LegalGapAuditReport:
    """Evaluate active architectural controls against the 52-proposition SoK incident grid."""
    known = set(ALL_REMEDIATING_CONTROLS)
    normalized = sorted({c.strip() for c in active_controls if c.strip()})
    valid_active = [c for c in normalized if c in known]
    unknown = [c for c in normalized if c not in known]
    active_set = set(valid_active)

    threat_only = 0
    covered_total = 0
    uncovered_ids: list[str] = []
    pillar_totals: dict[str, int] = {}
    pillar_covered: dict[str, int] = {}

    for prop in INCIDENT_PROPOSITIONS_52:
        pillar_totals[prop.pillar] = pillar_totals.get(prop.pillar, 0) + 1
        if prop.covered_by_threat_filter:
            threat_only += 1
        is_cov = prop.covered_by_threat_filter or (
            prop.remediating_code_control is not None
            and prop.remediating_code_control in active_set
        )
        if is_cov:
            covered_total += 1
            pillar_covered[prop.pillar] = pillar_covered.get(prop.pillar, 0) + 1
        else:
            uncovered_ids.append(prop.prop_id)

    total = len(INCIDENT_PROPOSITIONS_52)
    per_pillar = {
        pillar: round(pillar_covered.get(pillar, 0) / count, 6)
        for pillar, count in sorted(pillar_totals.items())
    }
    missing_controls = [c for c in ALL_REMEDIATING_CONTROLS if c not in active_set]

    return LegalGapAuditReport(
        total_incident_propositions=total,
        threat_filter_only_covered=threat_only,
        threat_filter_only_gaps=total - threat_only,
        active_code_controls=valid_active,
        unknown_controls=unknown,
        total_covered_with_code_controls=covered_total,
        remaining_uncovered_gaps=total - covered_total,
        coverage_rate=round(covered_total / total, 6),
        per_pillar_coverage=per_pillar,
        uncovered_proposition_ids=uncovered_ids,
        recommended_missing_controls=missing_controls,
    )
