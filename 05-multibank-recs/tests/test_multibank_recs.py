# Copyright (c) 2026 Mohammad Subhan Pasha. All Rights Reserved.
from fastapi.testclient import TestClient
from app.main import API_KEY_SECRET, app

client = TestClient(app)
HEADERS = {"X-API-Key": API_KEY_SECRET}


def test_unauthorized_rejected():
    r = client.post("/recs/v1/reconcile", json={
        "bank_entries": [{"bank": "HDFC", "ref_id": "T1", "amount": 100}],
        "ledger_entries": [{"erp_ref_id": "T1", "amount": 100}],
    })
    assert r.status_code == 401


def test_reconcile_categories_and_variance():
    r = client.post("/recs/v1/reconcile", headers=HEADERS, json={
        "account_scope": "TEST-SCOPE",
        "bank_entries": [
            {"bank": "HDFC", "ref_id": "REF-1", "amount": 1000.0},
            {"bank": "ICICI", "ref_id": "REF-2", "amount": 900.0},
            {"bank": "SBI", "ref_id": "REF-3", "amount": 300.0},
        ],
        "ledger_entries": [
            {"erp_ref_id": "REF-1", "amount": 1000.0},
            {"erp_ref_id": "REF-2", "amount": 1000.0},
            {"erp_ref_id": "REF-4", "amount": 200.0},
        ],
    })
    assert r.status_code == 200
    body = r.json()
    assert body["reconciled_count"] == 1
    assert body["mismatch_count"] == 1
    assert body["unmatched_count"] == 2
    assert body["net_variance"] == 0.0
