# Copyright (c) 2026 Mohammad Subhan Pasha. All Rights Reserved.
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_pause_and_approve():
    r = client.post("/mcp/v1/tools/call", json={
        "agent_id": "finops-agent",
        "session_id": "s1",
        "tool_name": "stripe_process_refund",
        "arguments": {"customer_id": "CUST-101", "amount": 50000, "currency": "INR"}
    })
    assert r.status_code == 200
    assert r.json()["status"] == "PENDING_APPROVAL"
    action_id = r.json()["action_id"]

    r2 = client.post(f"/mcp/v1/approvals/{action_id}", json={
        "approver_id": "mgr@corp.com",
        "manager_pin": "EXEC-9942",
        "approve": True,
        "note": "Approved after verification"
    })
    assert r2.status_code == 200
    assert r2.json()["status"] == "APPROVED_EXECUTED"