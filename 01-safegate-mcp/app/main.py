import os, json, uuid, hashlib, sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from enum import Enum
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings
from fastapi import FastAPI, APIRouter, HTTPException
from fastapi.responses import HTMLResponse

class Settings(BaseSettings):
    app_name: str = "SafeGate MCP Governance Gateway"
    app_version: str = "1.0.0"
    owner: str = "Mohammad Subhan Pasha"
    db_path: str = "data/safegate_audit.db"
    inr_approval_threshold: float = 25000.0
    usd_to_inr_rate: float = 84.0
    manager_secret_pin: str = "EXEC-9942"

settings = Settings()

class AuditLedger:
    GENESIS_HASH = "0" * 64
    def __init__(self, db_path: str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS governance_actions (action_id TEXT PRIMARY KEY, created_at TEXT, updated_at TEXT, agent_id TEXT, session_id TEXT, tool_name TEXT, risk_tier TEXT, amount_inr REAL, currency TEXT, original_amount REAL, payload_json TEXT, status TEXT, policy_reason TEXT, approver_id TEXT, decision_note TEXT, execution_result TEXT)")
            conn.execute("CREATE TABLE IF NOT EXISTS immutable_audit_chain (seq_id INTEGER PRIMARY KEY AUTOINCREMENT, recorded_at TEXT, action_id TEXT, event_type TEXT, actor TEXT, details_json TEXT, prev_hash TEXT, entry_hash TEXT)")
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn
    @staticmethod
    def _hash(t: str, aid: str, ev: str, act: str, det: str, prev: str) -> str:
        return hashlib.sha256(f"{t}|{aid}|{ev}|{act}|{det}|{prev}".encode()).hexdigest()
    def append_event(self, action_id: str, event_type: str, actor: str, details: Dict[str, Any]) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        det_json = json.dumps(details, sort_keys=True, separators=(",", ":"))
        with self._connect() as conn:
            row = conn.execute("SELECT entry_hash FROM immutable_audit_chain ORDER BY seq_id DESC LIMIT 1").fetchone()
            prev = row["entry_hash"] if row else self.GENESIS_HASH
            ehash = self._hash(now, action_id, event_type, actor, det_json, prev)
            cur = conn.execute("INSERT INTO immutable_audit_chain (recorded_at, action_id, event_type, actor, details_json, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?)", (now, action_id, event_type, actor, det_json, prev, ehash))
            return {"seq_id": cur.lastrowid, "entry_hash": ehash}
    def save_action(self, r: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute("INSERT INTO governance_actions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (r["action_id"], r["created_at"], r["updated_at"], r["agent_id"], r["session_id"], r["tool_name"], r["risk_tier"], r["amount_inr"], r["currency"], r["original_amount"], json.dumps(r["payload"]), r["status"], r["policy_reason"], None, None, None))
    def update_decision(self, action_id: str, status: str, approver_id: str, note: str, res: Optional[str]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute("UPDATE governance_actions SET status=?, updated_at=?, approver_id=?, decision_note=?, execution_result=? WHERE action_id=?", (status, now, approver_id, note, res, action_id))
    def get_action(self, action_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM governance_actions WHERE action_id=?", (action_id,)).fetchone()
            if not row: return None
            d = dict(row); d["payload"] = json.loads(d.pop("payload_json")); return d
    def list_actions(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM governance_actions ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r); d["payload"] = json.loads(d.pop("payload_json")); out.append(d)
            return out
    def list_chain(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM immutable_audit_chain ORDER BY seq_id DESC LIMIT ?", (limit,)).fetchall()]
    def verify_chain(self) -> Dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM immutable_audit_chain ORDER BY seq_id ASC").fetchall()
        prev = self.GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != prev or self._hash(r["recorded_at"], r["action_id"], r["event_type"], r["actor"], r["details_json"], r["prev_hash"]) != r["entry_hash"]:
                return {"valid": False, "checked_entries": len(rows)}
            prev = r["entry_hash"]
        return {"valid": True, "checked_entries": len(rows), "head_hash": prev}

class RiskTier(str, Enum):
    READ_ONLY = "READ_ONLY"
    MUTATE_CRITICAL = "MUTATE_CRITICAL"

class ActionStatus(str, Enum):
    AUTO_APPROVED = "AUTO_APPROVED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED_EXECUTED = "APPROVED_EXECUTED"
    REJECTED = "REJECTED"
    BLOCKED_POLICY = "BLOCKED_POLICY"

class ToolInvocationRequest(BaseModel):
    agent_id: str = "finops-refund-agent-v2"
    session_id: str = "sess_98412"
    tool_name: str = "stripe_process_refund"
    arguments: Dict[str, Any] = Field(default_factory=lambda: {"customer_id": "CUST-8841", "amount": 50000, "currency": "INR"})

class ManagerDecisionRequest(BaseModel):
    approver_id: str = "vp.finance@enterprise.com"
    manager_pin: str = "EXEC-9942"
    approve: bool = True
    note: str = "Verified against ERP ledger."

class GovernanceResponse(BaseModel):
    action_id: str
    status: ActionStatus
    risk_tier: RiskTier
    amount_inr: float
    requires_human_approval: bool
    policy_reason: str
    audit_hash: str
    execution_result: Optional[str] = None

CRITICAL = {"stripe_process_refund", "wire_transfer_execute", "drop_production_table", "iam_grant_admin_role"}
FORBIDDEN = {"rm_rf_root", "export_raw_pii_dump", "disable_audit_logging"}
ledger = AuditLedger(settings.db_path)

def evaluate_policy(tool_name: str, args: Dict[str, Any]):
    t = tool_name.strip().lower()
    orig = float(args.get("amount", 0.0) or 0.0)
    ccy = str(args.get("currency", "INR")).upper().strip()
    amt_inr = round(orig * settings.usd_to_inr_rate, 2) if ccy == "USD" else round(orig, 2)
    tier = RiskTier.MUTATE_CRITICAL if t in CRITICAL or t in FORBIDDEN else RiskTier.READ_ONLY
    if t in FORBIDDEN:
        return tier, amt_inr, ccy, orig, False, True, f"Blocked: {tool_name}"
    if t in CRITICAL and amt_inr >= 25000.0:
        return tier, amt_inr, ccy, orig, True, False, f"Paused for approval: INR {amt_inr:,.2f}"
    return tier, amt_inr, ccy, orig, False, False, "Cleared"

router = APIRouter(prefix="/mcp/v1", tags=["SafeGate MCP"])

@router.post("/tools/call", response_model=GovernanceResponse)
def tools_call(req: ToolInvocationRequest) -> GovernanceResponse:
    aid = f"sg_{uuid.uuid4().hex[:12]}"
    now = datetime.now(timezone.utc).isoformat()
    tier, amt_inr, ccy, orig, need_app, blocked, reason = evaluate_policy(req.tool_name, req.arguments)
    if blocked: st, res = ActionStatus.BLOCKED_POLICY, None
    elif need_app: st, res = ActionStatus.PENDING_APPROVAL, None
    else: st, res = ActionStatus.AUTO_APPROVED, f"EXECUTED [ERP-{aid[-6:].upper()}]"
    ledger.save_action({"action_id": aid, "created_at": now, "updated_at": now, "agent_id": req.agent_id, "session_id": req.session_id, "tool_name": req.tool_name, "risk_tier": tier.value, "amount_inr": amt_inr, "currency": ccy, "original_amount": orig, "payload": req.arguments, "status": st.value, "policy_reason": reason, "execution_result": res})
    log = ledger.append_event(aid, f"INTERCEPT_{st.value}", req.agent_id, {"tool": req.tool_name, "inr": amt_inr})
    return GovernanceResponse(action_id=aid, status=st, risk_tier=tier, amount_inr=amt_inr, requires_human_approval=need_app, policy_reason=reason, audit_hash=log["entry_hash"], execution_result=res)

@router.post("/approvals/{action_id}", response_model=GovernanceResponse)
def approvals(action_id: str, dec: ManagerDecisionRequest) -> GovernanceResponse:
    if dec.manager_pin != settings.manager_secret_pin: raise HTTPException(status_code=403, detail="Invalid PIN")
    ex = ledger.get_action(action_id)
    if not ex: raise HTTPException(status_code=404, detail="Not found")
    if ex["status"] != ActionStatus.PENDING_APPROVAL.value: raise HTTPException(status_code=409, detail="Already decided")
    if dec.approve: st, res, ev_t = ActionStatus.APPROVED_EXECUTED, f"SETTLED [ERP-{action_id[-6:].upper()}]: {ex['currency']} {ex['original_amount']}", "HUMAN_APPROVED"
    else: st, res, ev_t = ActionStatus.REJECTED, "ABORTED by reviewer", "HUMAN_REJECTED"
    ledger.update_decision(action_id, st.value, dec.approver_id, dec.note, res)
    log = ledger.append_event(action_id, ev_t, dec.approver_id, {"approved": dec.approve})
    return GovernanceResponse(action_id=action_id, status=st, risk_tier=ex["risk_tier"], amount_inr=ex["amount_inr"], requires_human_approval=False, policy_reason=dec.note, audit_hash=log["entry_hash"], execution_result=res)

@router.get("/actions")
def list_actions(): return {"items": ledger.list_actions(limit=50)}

@router.get("/audit/chain")
def audit_chain(): return {"integrity": ledger.verify_chain(), "entries": ledger.list_chain(limit=100)}

HTML = """<!DOCTYPE html><html><head><meta charset="UTF-8"/><title>SafeGate MCP</title>
<style>body{font-family:Segoe UI,sans-serif;background:#0b0f19;color:#e2e8f0;margin:24px}.box{max-width:1080px;margin:0 auto 16px;background:#131a2a;border:1px solid #243049;border-radius:8px;padding:18px}input,select,button{padding:8px;margin:4px;border-radius:6px;border:1px solid #243049;background:#0b0f19;color:#fff}button{background:#38bdf8;color:#0b0f19;font-weight:700;cursor:pointer}table{width:100%;border-collapse:collapse;font-size:.85rem}th,td{text-align:left;padding:8px;border-bottom:1px solid #243049}</style></head>
<body><div class="box"><h2>SafeGate MCP Governance Console - Mohammad Subhan Pasha</h2>
<select id="toolName"><option value="stripe_process_refund">stripe_process_refund</option><option value="wire_transfer_execute">wire_transfer_execute</option><option value="export_raw_pii_dump">export_raw_pii_dump</option></select>
<input id="amount" type="number" value="50000"/><select id="currency"><option value="INR">INR</option><option value="USD">USD</option></select>
<button onclick="sendCall()">Run Tool Call</button></div>
<div class="box"><table><thead><tr><th>ID</th><th>Tool</th><th>INR</th><th>Status</th><th>Action</th></tr></thead><tbody id="rows"></tbody></table></div>
<script>
async function sendCall(){await fetch('/mcp/v1/tools/call',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({agent_id:'finops-agent',session_id:'s1',tool_name:document.getElementById('toolName').value,arguments:{customer_id:'CUST-101',amount:Number(document.getElementById('amount').value),currency:document.getElementById('currency').value}})});loadRows()}
async function decide(id,approve){await fetch('/mcp/v1/approvals/'+id,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({approver_id:'mgr@corp.com',manager_pin:'EXEC-9942',approve:approve})});loadRows()}
async function loadRows(){const r=await fetch('/mcp/v1/actions');const d=await r.json();const tb=document.getElementById('rows');tb.innerHTML='';for(const x of d.items){const ctl=x.status==='PENDING_APPROVAL'?`<button onclick="decide('${x.action_id}',true)">Approve</button> <button onclick="decide('${x.action_id}',false)">Reject</button>`:(x.execution_result||x.policy_reason);tb.innerHTML+=`<tr><td>${x.action_id}</td><td>${x.tool_name}</td><td>${x.amount_inr}</td><td>${x.status}</td><td>${ctl}</td></tr>`}}
loadRows();
</script></body></html>"""

app = FastAPI(title=settings.app_name, version=settings.app_version)
app.include_router(router)

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def root() -> str: return HTML
