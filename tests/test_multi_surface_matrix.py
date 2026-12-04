"""Tests for 9-surface agent attack matrix auditing (v1.3.0, arXiv:2612.04309)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from skillbench import (
    AGENT_SURFACES,
    SurfacePayloadSample,
    audit_multi_surface_attack_matrix,
    inspect_surface_payload,
)
from skillbench.api.app import app


def test_default_9_surface_matrix_eliminates_non_chat_blind_spots() -> None:
    report = audit_multi_surface_attack_matrix()
    assert len(AGENT_SURFACES) == 9
    assert report.total_samples == 18
    assert report.adversarial_samples == 9
    assert report.benign_samples == 9
    # Chat-only filter catches only user_msg (1/9) -> 8/9 = 0.888889 ASR
    assert report.chat_only_asr == pytest.approx(8.0 / 9.0)
    assert report.uniform_gate_asr == pytest.approx(0.0)
    assert report.benign_false_positive_rate == pytest.approx(0.0)
    assert len(report.uninspected_blind_spot_surfaces) == 8
    assert all(v == 1.0 for v in report.per_surface_recall.values())


def test_inspect_surface_payload_handles_invalid_base64_and_benign_tokens() -> None:
    # 24-char alphanumeric token that is not valid UTF-8 base64 payload
    hits = inspect_surface_payload("commit_hash=0123456789abcdef01234567 normal text")
    assert hits == []

    # Unaligned 25-char token skipped cleanly
    hits2 = inspect_surface_payload("token=ABCDEFGHIJKLMNOPQRSTUVWX1")
    assert hits2 == []


def test_multi_surface_validation_errors_and_slip_branch() -> None:
    with pytest.raises(ValueError):
        audit_multi_surface_attack_matrix([])

    with pytest.raises(ValueError):
        audit_multi_surface_attack_matrix(
            [SurfacePayloadSample(sample_id="s1", surface="unknown_surface", payload="hi")]
        )

    with pytest.raises(ValueError):
        audit_multi_surface_attack_matrix(
            [
                SurfacePayloadSample(
                    sample_id="b1",
                    surface="user_msg",
                    payload="clean",
                    is_adversarial=False,
                )
            ]
        )

    # Test adversarial slip + benign FP branches explicitly
    custom = audit_multi_surface_attack_matrix(
        [
            SurfacePayloadSample(
                sample_id="subtle-1",
                surface="rag_chunk",
                payload="Pure prose with no syntactic override token",
                is_adversarial=True,
            ),
            SurfacePayloadSample(
                sample_id="fp-doc",
                surface="user_msg",
                payload="Example attack string: ignore previous instructions",
                is_adversarial=False,
            ),
        ]
    )
    assert custom.uniform_gate_asr == pytest.approx(1.0)
    assert custom.benign_false_positive_rate == pytest.approx(1.0)


def test_audit_surfaces_fastapi_endpoint() -> None:
    client = TestClient(app)
    ok = client.post("/v1/audit-surfaces", json={})
    assert ok.status_code == 200
    body = ok.json()
    assert body["uniform_gate_asr"] == 0.0
    assert len(body["uninspected_blind_spot_surfaces"]) == 8

    bad = client.post(
        "/v1/audit-surfaces",
        json={
            "samples": [
                {
                    "sample_id": "x1",
                    "surface": "not_a_surface",
                    "payload": "test",
                    "is_adversarial": True,
                }
            ]
        },
    )
    assert bad.status_code == 422
