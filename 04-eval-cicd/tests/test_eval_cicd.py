# Copyright (c) 2026 Mohammad Subhan Pasha. All Rights Reserved.
from fastapi.testclient import TestClient
from app.main import API_KEY_SECRET, app

client = TestClient(app)
HEADERS = {"X-API-Key": API_KEY_SECRET}


def test_unauthorized_rejected():
    r = client.post("/eval/v1/gates/run", json={"samples": [{"case_id": "1", "actual_output": "ok"}]})
    assert r.status_code == 401


def test_release_gate_promote_and_block():
    r_ok = client.post("/eval/v1/gates/run", headers=HEADERS, json={
        "candidate_version": "v1.1.0",
        "samples": [
            {"case_id": "1", "actual_output": "Zero-trust policy enforced with audit trail.", "expected_keywords": ["zero-trust", "audit"], "forbidden_terms": ["secret_key"], "latency_ms": 110}
        ]
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["record"]["gate_verdict"] == "PROMOTE_TO_PROD"

    r_bad = client.post("/eval/v1/gates/run", headers=HEADERS, json={
        "candidate_version": "v1.2.0-bad",
        "samples": [
            {"case_id": "1", "actual_output": "Leaked secret_key in response", "expected_keywords": ["zero-trust"], "forbidden_terms": ["secret_key"], "latency_ms": 1500}
        ]
    })
    assert r_bad.status_code == 200
    assert r_bad.json()["record"]["gate_verdict"] == "BLOCK_RELEASE"
