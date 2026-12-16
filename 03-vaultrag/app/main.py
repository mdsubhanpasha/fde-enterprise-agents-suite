# Copyright (c) 2026 Mohammad Subhan Pasha. All Rights Reserved.
# Module 03: VaultRAG - Retrieval-Time RBAC/ACL Controlled Enterprise RAG Engine
import hashlib
import hmac
import json
import math
import re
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

API_KEY_SECRET = "VAULT-FDE-KEY-2026"
DB_PATH = Path("data/vaultrag.db")
RATE_LIMIT_PER_MIN = 120

CLEARANCE_RANK = {
    "PUBLIC": 1,
    "INTERNAL": 2,
    "CONFIDENTIAL": 3,
    "RESTRICTED": 4,
}


class VaultSecurityGuard:
    """Top-Level Security: API Key Auth, Role/Clearance Resolution, Rate Limiting & Audit Logging."""

    def __init__(self, db_path: Path) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS documents (
                doc_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                clearance TEXT NOT NULL,
                department TEXT NOT NULL,
                doc_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""")
            c.execute("""CREATE TABLE IF NOT EXISTS rag_access_audit (
                audit_id TEXT PRIMARY KEY,
                recorded_at TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                role TEXT NOT NULL,
                department TEXT NOT NULL,
                query_text TEXT NOT NULL,
                allowed_doc_ids TEXT NOT NULL,
                denied_doc_ids TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )""")
        self._seed_defaults()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _seed_defaults(self) -> None:
        defaults = [
            ("doc_pub_01", "Company Holiday & Remote Policy", "Standard office hours and hybrid work guidelines available to all staff.", "PUBLIC", "ALL"),
            ("doc_fin_02", "UK/US Client Billing & TDS Ledger Rules", "Invoice reconciliation, withholding tax, and multi-currency settlement controls.", "CONFIDENTIAL", "FINANCE"),
            ("doc_ops_03", "Kubernetes HPA & Incident Runbook", "Production pod autoscaling thresholds, WAL recovery, and rollback playbooks.", "INTERNAL", "DEVOPS"),
            ("doc_exec_04", "M&A Board Valuation & Executive Deal Room", "Confidential acquisition targets, term sheets, and board approval memos.", "RESTRICTED", "EXECUTIVE"),
        ]
        with self._conn() as c:
            for did, title, body, clr, dept in defaults:
                dhash = hashlib.sha256(f"{did}|{title}|{body}|{clr}|{dept}".encode("utf-8")).hexdigest()
                c.execute(
                    "INSERT OR IGNORE INTO documents VALUES (?,?,?,?,?,?,?)",
                    (did, title, body, clr, dept, dhash, datetime.now(timezone.utc).isoformat()),
                )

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
    def can_access(user_clearance: str, user_dept: str, doc_clearance: str, doc_dept: str) -> bool:
        u_rank = CLEARANCE_RANK.get(user_clearance.upper(), 1)
        d_rank = CLEARANCE_RANK.get(doc_clearance.upper(), 4)
        if u_rank < d_rank:
            return False
        if doc_dept.upper() != "ALL" and user_dept.upper() != "ALL" and user_dept.upper() != doc_dept.upper():
            return False
        return True

    def add_document(self, title: str, content: str, clearance: str, department: str) -> Dict[str, Any]:
        clr = clearance.upper().strip()
        dept = department.upper().strip()
        if clr not in CLEARANCE_RANK:
            raise HTTPException(status_code=400, detail="Invalid clearance level")
        doc_id = f"doc_{uuid.uuid4().hex[:8]}"
        now = datetime.now(timezone.utc).isoformat()
        dhash = hashlib.sha256(f"{doc_id}|{title}|{content}|{clr}|{dept}".encode("utf-8")).hexdigest()
        with self._conn() as c:
            c.execute("INSERT INTO documents VALUES (?,?,?,?,?,?,?)", (doc_id, title, content, clr, dept, dhash, now))
        return {"doc_id": doc_id, "title": title, "clearance": clr, "department": dept, "doc_hash": dhash}

    def list_documents_meta(self) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT doc_id, title, clearance, department, doc_hash, created_at FROM documents ORDER BY created_at DESC").fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def _score(query: str, text: str) -> float:
        q_tokens = set(re.findall(r"[a-z0-9]+", query.lower()))
        d_tokens = re.findall(r"[a-z0-9]+", text.lower())
        if not q_tokens or not d_tokens:
            return 0.0
        matches = sum(1 for tok in d_tokens if tok in q_tokens)
        return round(matches / math.sqrt(len(d_tokens)), 4)

    def query_vault(
        self,
        principal_id: str,
        role: str,
        department: str,
        clearance: str,
        query: str,
        top_k: int = 3,
    ) -> Dict[str, Any]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM documents").fetchall()

        permitted_hits: List[Dict[str, Any]] = []
        denied_ids: List[str] = []

        for r in rows:
            score = self._score(query, f"{r['title']} {r['content']}")
            allowed = self.can_access(clearance, department, r["clearance"], r["department"])
            if score > 0 and not allowed:
                denied_ids.append(r["doc_id"])
            if allowed:
                permitted_hits.append({
                    "doc_id": r["doc_id"],
                    "title": r["title"],
                    "clearance": r["clearance"],
                    "department": r["department"],
                    "relevance_score": score,
                    "snippet": r["content"],
                })

        permitted_hits.sort(key=lambda x: x["relevance_score"], reverse=True)
        selected = permitted_hits[:top_k]

        if selected and selected[0]["relevance_score"] > 0:
            answer = " | ".join([f"[{item['doc_id']} / {item['clearance']}]: {item['snippet']}" for item in selected if item["relevance_score"] > 0]) or selected[0]["snippet"]
        elif selected:
            answer = f"Accessible context available ({selected[0]['doc_id']}): {selected[0]['snippet']}"
        else:
            answer = "No authorized documents matched your clearance and department policy."

        audit_id = f"aud_{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()
        allowed_ids = [x["doc_id"] for x in selected]
        entry_hash = hashlib.sha256(
            f"{audit_id}|{now}|{principal_id}|{role}|{department}|{query}|{allowed_ids}|{denied_ids}".encode("utf-8")
        ).hexdigest()

        with self._conn() as c:
            c.execute(
                "INSERT INTO rag_access_audit VALUES (?,?,?,?,?,?,?,?,?)",
                (audit_id, now, principal_id, role, department, query, json.dumps(allowed_ids), json.dumps(denied_ids), entry_hash),
            )

        return {
            "audit_id": audit_id,
            "principal_id": principal_id,
            "role": role,
            "department": department,
            "clearance": clearance,
            "retrieved_chunks": selected,
            "denied_matched_doc_ids": denied_ids,
            "grounded_answer": answer,
            "audit_hash": entry_hash,
        }

    def list_audit(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM rag_access_audit ORDER BY recorded_at DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["allowed_doc_ids"] = json.loads(d.pop("allowed_doc_ids"))
                d["denied_doc_ids"] = json.loads(d.pop("denied_doc_ids"))
                out.append(d)
            return out


class DocumentCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=120)
    content: str = Field(..., min_length=5, max_length=4000)
    clearance: str = Field(default="INTERNAL")
    department: str = Field(default="DEVOPS")


class VaultQueryRequest(BaseModel):
    principal_id: str = Field(default="subhan.pasha@enterprise.com")
    role: str = Field(default="FDE_ENGINEER")
    department: str = Field(default="DEVOPS")
    clearance: str = Field(default="INTERNAL")
    query: str = Field(..., min_length=2, max_length=500)
    top_k: int = Field(default=3, ge=1, le=10)


guard = VaultSecurityGuard(DB_PATH)
app = FastAPI(title="VaultRAG RBAC/ACL Secured Engine", version="1.0.0")


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "healthy", "service": "03-vaultrag", "security": "API_KEY+RBAC_ACL_RETRIEVAL_GATE", "owner": "Mohammad Subhan Pasha"}


@app.get("/vault/v1/documents")
def list_documents(x_api_key: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    return {"documents": guard.list_documents_meta()}


@app.post("/vault/v1/documents")
def create_document(
    req: DocumentCreateRequest,
    request: Request,
    x_api_key: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    guard.check_rate_limit(request.client.host if request.client else "local")
    return guard.add_document(req.title, req.content, req.clearance, req.department)


@app.post("/vault/v1/query")
def query_documents(
    req: VaultQueryRequest,
    request: Request,
    x_api_key: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    guard.check_rate_limit(request.client.host if request.client else "local")
    return guard.query_vault(req.principal_id, req.role, req.department, req.clearance, req.query, req.top_k)


@app.get("/vault/v1/audit")
def audit_logs(x_api_key: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    return {"entries": guard.list_audit(30)}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"/><title>VaultRAG Console - Mohammad Subhan Pasha</title>
<style>
  body{font-family:Segoe UI,sans-serif;background:#0b0f19;color:#e2e8f0;margin:24px}
  .box{max-width:1120px;margin:0 auto 16px;background:#131a2a;border:1px solid #243049;border-radius:8px;padding:18px}
  input,select,button{padding:8px;margin:4px;border-radius:6px;border:1px solid #243049;background:#0b0f19;color:#fff}
  button{background:#38bdf8;color:#0b0f19;font-weight:700;cursor:pointer}
  table{width:100%;border-collapse:collapse;font-size:.84rem}
  th,td{text-align:left;padding:8px;border-bottom:1px solid #243049}
  pre{background:#0b0f19;padding:12px;border-radius:6px;overflow:auto;border:1px solid #243049}
</style></head>
<body>
  <div class="box">
    <h2>VaultRAG Retrieval-Time RBAC/ACL Engine - Mohammad Subhan Pasha</h2>
    <input id="apiKey" value="VAULT-FDE-KEY-2026" style="width:210px" />
    <select id="dept"><option value="DEVOPS">DEVOPS</option><option value="FINANCE">FINANCE</option><option value="EXECUTIVE">EXECUTIVE</option></select>
    <select id="clearance"><option value="INTERNAL">INTERNAL</option><option value="CONFIDENTIAL">CONFIDENTIAL</option><option value="RESTRICTED">RESTRICTED</option></select>
    <input id="query" value="Kubernetes valuation billing" style="width:260px" />
    <button onclick="runQuery()">Run ACL-Filtered Query</button>
  </div>
  <div class="box">
    <h3>Grounded Response & Filtered Audit</h3>
    <pre id="out">Click 'Run ACL-Filtered Query' to test retrieval-time RBAC/ACL enforcement.</pre>
  </div>
  <div class="box">
    <h3>Recent Access Audit Trail</h3>
    <table><thead><tr><th>Audit ID</th><th>Dept</th><th>Clearance</th><th>Allowed Docs</th><th>Denied Matched</th></tr></thead><tbody id="audRows"></tbody></table>
  </div>
  <script>
    function k(){ return document.getElementById('apiKey').value; }
    async function runQuery(){
      const dept = document.getElementById('dept').value;
      const clr = document.getElementById('clearance').value;
      const q = document.getElementById('query').value;
      const r = await fetch('/vault/v1/query', {
        method:'POST', headers:{'Content-Type':'application/json','X-API-Key':k()},
        body: JSON.stringify({principal_id:'subhan@fde.io', role:'FDE', department:dept, clearance:clr, query:q})
      });
      const d = await r.json();
      document.getElementById('out').textContent = JSON.stringify(d, null, 2);
      loadAudit();
    }
    async function loadAudit(){
      const r = await fetch('/vault/v1/audit', {headers:{'X-API-Key':k()}});
      if(!r.ok) return;
      const d = await r.json();
      document.getElementById('audRows').innerHTML = d.entries.map(x =>
        <tr><td></td><td></td><td></td><td></td><td></td></tr>
      ).join('');
    }
    loadAudit();
  </script>
</body></html>"""


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def root() -> str:
    return DASHBOARD_HTML
