# Copyright (c) 2026 Mohammad Subhan Pasha. All Rights Reserved.
from fastapi.testclient import TestClient
from app.main import API_KEY_SECRET, app

client = TestClient(app)
HEADERS = {"X-API-Key": API_KEY_SECRET}


def test_unauthorized_rejected():
    r = client.post("/vault/v1/query", json={"query": "Kubernetes"})
    assert r.status_code == 401


def test_acl_blocks_restricted_and_cross_dept():
    r = client.post("/vault/v1/query", headers=HEADERS, json={
        "principal_id": "user_ops",
        "role": "DEVOPS_ENGINEER",
        "department": "DEVOPS",
        "clearance": "INTERNAL",
        "query": "Kubernetes valuation billing",
    })
    assert r.status_code == 200
    body = r.json()
    retrieved_ids = [x["doc_id"] for x in body["retrieved_chunks"]]
    assert "doc_ops_03" in retrieved_ids
    assert "doc_exec_04" not in retrieved_ids
    assert "doc_fin_02" not in retrieved_ids
    assert "doc_exec_04" in body["denied_matched_doc_ids"]
