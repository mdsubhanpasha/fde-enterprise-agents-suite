# Copyright (c) 2026 Mohammad Subhan Pasha. All Rights Reserved.
# Module 05: Multi-Bank Recs - Multi-Bank Statement & Ledger Reconciliation Engine
import hashlib
import hmac
import json
import sqlite3
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

API_KEY_SECRET = "RECS-FDE-KEY-2026"
RECS_SIGNING_SECRET = b"RECS-HMAC-SIG-SECRET-2026"
DB_PATH = Path("data/multibank_recs.db")
RATE_LIMIT_PER_MIN = 120


class RecsSecurityGuard:
    """Top-Level Security: API Key Auth, Rate Limiting & Signed Reconciliation Batches."""

    def __init__(self, db_path: Path) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS reconciliation_runs (
                batch_id TEXT PRIMARY KEY,
                reconciled_at TEXT NOT NULL,
                account_scope TEXT NOT NULL,
                reconciled_count INTEGER NOT NULL,
                mismatch_count INTEGER NOT NULL,
                unmatched_count INTEGER NOT NULL,
                net_variance REAL NOT NULL,
                results_json TEXT NOT NULL,
                batch_signature TEXT NOT NULL
            )""")

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def check_rate_limit(self, client_id: str) -> None:
        now = time.time()
        q = self._hits[client_id]
        while q and now - q[0] > 60.0:
            q.popleft()
        if len(q) >= RATE_LIMIT_PER_MIN:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        q.append(now)

    @staticmethod
    def verify_api_key(x_api_key: Optional[str]) -> None:
        if not x_api_key or not hmac.compare_digest(x_api_key.strip(), API_KEY_SECRET):
            raise HTTPException(status_code=401, detail="Unauthorized: Missing or invalid X-API-Key")

    @staticmethod
    def sign_batch(payload_str: str) -> str:
        return hmac.new(RECS_SIGNING_SECRET, payload_str.encode("utf-8"), hashlib.sha256).hexdigest()

    def save_run(self, rec: Dict[str, Any]) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO reconciliation_runs VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    rec["batch_id"], rec["reconciled_at"], rec["account_scope"],
                    rec["reconciled_count"], rec["mismatch_count"], rec["unmatched_count"],
                    rec["net_variance"], json.dumps(rec["results"]), rec["batch_signature"],
                ),
            )

    def list_runs(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM reconciliation_runs ORDER BY reconciled_at DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["results"] = json.loads(d.pop("results_json"))
                out.append(d)
            return out


class BankEntry(BaseModel):
    bank: str = Field(..., min_length=2)
    ref_id: str = Field(..., min_length=2)
    amount: float


class LedgerEntry(BaseModel):
    erp_ref_id: str = Field(..., min_length=2)
    amount: float
    narration: str = Field(default="ERP Voucher")


class ReconcileRequest(BaseModel):
    account_scope: str = Field(default="MULTI-BANK-ZONE-LEDGER", min_length=2, max_length=80)
    tolerance: float = Field(default=0.01, ge=0.0, le=1000.0)
    bank_entries: List[BankEntry] = Field(..., min_length=1)
    ledger_entries: List[LedgerEntry] = Field(..., min_length=1)


def reconcile_batch(req: ReconcileRequest) -> Dict[str, Any]:
    ledger_map: Dict[str, LedgerEntry] = {e.erp_ref_id.strip().upper(): e for e in req.ledger_entries}
    matched_refs = set()
    items: List[Dict[str, Any]] = []

    rec_cnt = 0
    mis_cnt = 0
    unm_cnt = 0
    net_var = 0.0

    for b in req.bank_entries:
        key = b.ref_id.strip().upper()
        l_entry = ledger_map.get(key)
        if l_entry is not None:
            matched_refs.add(key)
            diff = round(float(b.amount) - float(l_entry.amount), 2)
            if abs(diff) <= req.tolerance:
                rec_cnt += 1
                items.append({
                    "ref_id": key,
                    "bank": b.bank,
                    "bank_amount": float(b.amount),
                    "ledger_amount": float(l_entry.amount),
                    "variance": diff,
                    "status": "RECONCILED",
                })
            else:
                mis_cnt += 1
                net_var = round(net_var + diff, 2)
                items.append({
                    "ref_id": key,
                    "bank": b.bank,
                    "bank_amount": float(b.amount),
                    "ledger_amount": float(l_entry.amount),
                    "variance": diff,
                    "status": "AMOUNT_MISMATCH",
                })
        else:
            unm_cnt += 1
            net_var = round(net_var + float(b.amount), 2)
            items.append({
                "ref_id": key,
                "bank": b.bank,
                "bank_amount": float(b.amount),
                "ledger_amount": None,
                "variance": float(b.amount),
                "status": "UNMATCHED_BANK",
            })

    for key, l_entry in ledger_map.items():
        if key not in matched_refs:
            unm_cnt += 1
            net_var = round(net_var - float(l_entry.amount), 2)
            items.append({
                "ref_id": key,
                "bank": "ERP_ONLY",
                "bank_amount": None,
                "ledger_amount": float(l_entry.amount),
                "variance": round(-float(l_entry.amount), 2),
                "status": "UNMATCHED_LEDGER",
            })

    batch_id = f"rec_{uuid.uuid4().hex[:10]}"
    now = datetime.now(timezone.utc).isoformat()
    sig_payload = json.dumps({
        "batch_id": batch_id,
        "account_scope": req.account_scope,
        "reconciled_count": rec_cnt,
        "mismatch_count": mis_cnt,
        "unmatched_count": unm_cnt,
        "net_variance": net_var,
    }, sort_keys=True)
    sig = RecsSecurityGuard.sign_batch(sig_payload)

    record = {
        "batch_id": batch_id,
        "reconciled_at": now,
        "account_scope": req.account_scope,
        "reconciled_count": rec_cnt,
        "mismatch_count": mis_cnt,
        "unmatched_count": unm_cnt,
        "net_variance": net_var,
        "results": items,
        "batch_signature": sig,
    }
    return record


guard = RecsSecurityGuard(DB_PATH)
app = FastAPI(title="Multi-Bank Reconciliation Engine", version="1.0.0")


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "healthy", "service": "05-multibank-recs", "security": "API_KEY+HMAC_SIGNED_BATCH", "owner": "Mohammad Subhan Pasha"}


@app.post("/recs/v1/reconcile")
def run_reconcile(
    req: ReconcileRequest,
    request: Request,
    x_api_key: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    guard.check_rate_limit(request.client.host if request.client else "local")
    rec = reconcile_batch(req)
    guard.save_run(rec)
    return rec


@app.get("/recs/v1/runs")
def list_runs(x_api_key: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    return {"runs": guard.list_runs(30)}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"/><title>Multi-Bank Recs Console - Mohammad Subhan Pasha</title>
<style>
  body{font-family:Segoe UI,sans-serif;background:#0b0f19;color:#e2e8f0;margin:24px}
  .box{max-width:1120px;margin:0 auto 16px;background:#131a2a;border:1px solid #243049;border-radius:8px;padding:18px}
  input,button{padding:8px;margin:4px;border-radius:6px;border:1px solid #243049;background:#0b0f19;color:#fff}
  button{background:#38bdf8;color:#0b0f19;font-weight:700;cursor:pointer}
  table{width:100%;border-collapse:collapse;font-size:.84rem}
  th,td{text-align:left;padding:8px;border-bottom:1px solid #243049}
</style></head>
<body>
  <div class="box">
    <h2>Multi-Bank Statement & Ledger Reconciliation Engine - Mohammad Subhan Pasha</h2>
    <input id="apiKey" value="RECS-FDE-KEY-2026" style="width:210px" />
    <input id="scope" value="ZONE-MULTI-BANK-DEC-2026" style="width:240px" />
    <button onclick="runSampleRecs()">Run Multi-Bank Reconciliation</button>
  </div>
  <div class="box">
    <h3>Reconciliation Batches</h3>
    <table><thead><tr><th>Batch ID</th><th>Scope</th><th>Reconciled</th><th>Mismatch</th><th>Unmatched</th><th>Net Variance</th></tr></thead><tbody id="rows"></tbody></table>
  </div>
  <script>
    function k(){ return document.getElementById('apiKey').value; }
    async function runSampleRecs(){
      await fetch('/recs/v1/reconcile', {
        method:'POST', headers:{'Content-Type':'application/json','X-API-Key':k()},
        body: JSON.stringify({
          account_scope: document.getElementById('scope').value,
          bank_entries: [
            {bank:'HDFC', ref_id:'TXN-1001', amount:25000.0},
            {bank:'ICICI', ref_id:'TXN-1002', amount:14500.0},
            {bank:'SBI', ref_id:'TXN-1003', amount:9200.0}
          ],
          ledger_entries: [
            {erp_ref_id:'TXN-1001', amount:25000.0, narration:'Client Settlement'},
            {erp_ref_id:'TXN-1002', amount:15000.0, narration:'Vendor Invoice'},
            {erp_ref_id:'TXN-1004', amount:6000.0, narration:'TDS / Fee Entry'}
          ]
        })
      });
      loadRuns();
    }
    async function loadRuns(){
      const r = await fetch('/recs/v1/runs', {headers:{'X-API-Key':k()}});
      if(!r.ok) return;
      const d = await r.json();
      document.getElementById('rows').innerHTML = d.runs.map(x =>
        <tr><td></td><td></td><td></td><td></td><td></td><td></td></tr>
      ).join('');
    }
    loadRuns();
  </script>
</body></html>"""


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def root() -> str:
    return DASHBOARD_HTML
