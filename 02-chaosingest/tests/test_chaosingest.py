# Copyright (c) 2026 Mohammad Subhan Pasha. All Rights Reserved.
import json
from fastapi.testclient import TestClient
from app.main import API_KEY_SECRET, SecurityGuard, app

client = TestClient(app)
HEADERS = {"X-API-Key": API_KEY_SECRET}


def test_security_blocks_unauthorized():
    r = client.post("/ingest/v1/events", json={"source_system": "s1", "payload": {"customer_id": "C1", "amount_inr": 100}})
    assert r.status_code == 401


def test_hmac_tamper_rejected():
    body = json.dumps({"source_system": "s1", "payload": {"customer_id": "C1", "amount_inr": 500}}).encode("utf-8")
    r = client.post("/ingest/v1/events", content=body, headers={**HEADERS, "X-Signature": "deadbeef" * 8, "Content-Type": "application/json"})
    assert r.status_code == 401

    valid_sig = SecurityGuard.compute_signature(body)
    r_ok = client.post("/ingest/v1/events", content=body, headers={**HEADERS, "X-Signature": valid_sig, "Content-Type": "application/json"})
    assert r_ok.status_code == 200
    assert r_ok.json()["hmac_verified"] is True


def test_self_healing_and_dlq_replay():
    # 1. Drifted schema with currency symbol auto-heals and converts USD -> INR
    r1 = client.post("/ingest/v1/events", headers=HEADERS, json={
        "source_system": "sap-legacy",
        "payload": {"clientId": "cust-501", "txn_amount": "USD 100.00", "ccy": "usd"}
    })
    assert r1.status_code == 200
    assert r1.json()["outcome"] == "HEALED_AND_INGESTED"
    assert r1.json()["record"]["amount_inr"] == 8400.0

    # 2. Corrupt payload goes to DLQ and then replays cleanly
    r2 = client.post("/ingest/v1/events", headers=HEADERS, json={
        "source_system": "broken-feed",
        "payload": {"txn_amount": "BAD_AMT"}
    })
    assert r2.status_code == 200
    assert r2.json()["outcome"] == "QUARANTINED_DLQ"
    dlq_id = r2.json()["dlq_id"]

    r3 = client.post(f"/ingest/v1/dlq/{dlq_id}/replay", headers=HEADERS, json={"customer_id": "CUST-501", "amount_inr": 2500})
    assert r3.status_code == 200
    assert r3.json()["outcome"] == "REPLAYED_AND_INGESTED"
