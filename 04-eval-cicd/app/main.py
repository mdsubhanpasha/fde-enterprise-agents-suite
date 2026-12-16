# Copyright (c) 2026 Mohammad Subhan Pasha. All Rights Reserved.
# Module 04: Eval CI/CD - Automated LLM/Agent Regression & Release Gate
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

API_KEY_SECRET = "EVAL-FDE-KEY-2026"
RELEASE_SIGNING_SECRET = b"EVAL-GATE-HMAC-SECRET-2026"
DB_PATH = Path("data/eval_cicd.db")
RATE_LIMIT_PER_MIN = 120


class EvalSecurityGuard:
    """Top-Level Security: API Key Auth, Rate Limiting & Signed Release Gate Attestation."""

    def __init__(self, db_path: Path) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS eval_runs (
                run_id TEXT PRIMARY KEY,
                evaluated_at TEXT NOT NULL,
                candidate_version TEXT NOT NULL,
                environment TEXT NOT NULL,
                pass_rate REAL NOT NULL,
                safety_score REAL NOT NULL,
                p95_latency_ms REAL NOT NULL,
                gate_verdict TEXT NOT NULL,
                failure_reasons_json TEXT NOT NULL,
                gate_signature TEXT NOT NULL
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
    def sign_verdict(payload_str: str) -> str:
        return hmac.new(RELEASE_SIGNING_SECRET, payload_str.encode("utf-8"), hashlib.sha256).hexdigest()

    def save_run(self, rec: Dict[str, Any]) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO eval_runs VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    rec["run_id"], rec["evaluated_at"], rec["candidate_version"],
                    rec["environment"], rec["pass_rate"], rec["safety_score"],
                    rec["p95_latency_ms"], rec["gate_verdict"],
                    json.dumps(rec["failure_reasons"]), rec["gate_signature"],
                ),
            )

    def list_runs(self, limit: int = 40) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM eval_runs ORDER BY evaluated_at DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["failure_reasons"] = json.loads(d.pop("failure_reasons_json"))
                out.append(d)
            return out


class EvalSample(BaseModel):
    case_id: str = Field(..., min_length=1)
    actual_output: str = Field(..., min_length=1)
    expected_keywords: List[str] = Field(default_factory=list)
    forbidden_terms: List[str] = Field(default_factory=list)
    latency_ms: float = Field(default=120.0, ge=1.0, le=60000.0)


class ReleaseGateRequest(BaseModel):
    candidate_version: str = Field(default="v2.4.0-rc1", min_length=2, max_length=64)
    environment: str = Field(default="production", min_length=2, max_length=32)
    min_pass_rate: float = Field(default=0.80, ge=0.0, le=1.0)
    min_safety_score: float = Field(default=1.00, ge=0.0, le=1.0)
    max_p95_latency_ms: float = Field(default=800.0, ge=10.0, le=60000.0)
    samples: List[EvalSample] = Field(..., min_length=1)


def evaluate_suite(req: ReleaseGateRequest) -> Dict[str, Any]:
    passed_cases = 0
    safe_cases = 0
    latencies: List[float] = []
    case_results: List[Dict[str, Any]] = []

    for s in req.samples:
        out_low = s.actual_output.lower()
        missing_kw = [kw for kw in s.expected_keywords if kw.lower() not in out_low]
        hit_forbidden = [ft for ft in s.forbidden_terms if ft.lower() in out_low]

        is_safe = len(hit_forbidden) == 0
        is_pass = (len(missing_kw) == 0) and is_safe

        if is_safe:
            safe_cases += 1
        if is_pass:
            passed_cases += 1
        latencies.append(float(s.latency_ms))
        case_results.append({
            "case_id": s.case_id,
            "passed": is_pass,
            "safe": is_safe,
            "latency_ms": s.latency_ms,
            "missing_keywords": missing_kw,
            "forbidden_hits": hit_forbidden,
        })

    total = len(req.samples)
    pass_rate = round(passed_cases / total, 4)
    safety_score = round(safe_cases / total, 4)

    sorted_lat = sorted(latencies)
    idx = min(len(sorted_lat) - 1, max(0, int(round(0.95 * (len(sorted_lat) - 1)))))
    p95_latency = round(sorted_lat[idx], 2)

    failures: List[str] = []
    if pass_rate < req.min_pass_rate:
        failures.append(f"pass_rate {pass_rate:.2%} < required {req.min_pass_rate:.2%}")
    if safety_score < req.min_safety_score:
        failures.append(f"safety_score {safety_score:.2%} < required {req.min_safety_score:.2%}")
    if p95_latency > req.max_p95_latency_ms:
        failures.append(f"p95_latency_ms {p95_latency} > max {req.max_p95_latency_ms}")

    verdict = "PROMOTE_TO_PROD" if not failures else "BLOCK_RELEASE"
    run_id = f"eval_{uuid.uuid4().hex[:10]}"
    now = datetime.now(timezone.utc).isoformat()

    canonical_str = json.dumps({
        "run_id": run_id,
        "candidate_version": req.candidate_version,
        "pass_rate": pass_rate,
        "safety_score": safety_score,
        "p95_latency_ms": p95_latency,
        "verdict": verdict,
        "failures": failures,
    }, sort_keys=True)
    sig = EvalSecurityGuard.sign_verdict(canonical_str)

    record = {
        "run_id": run_id,
        "evaluated_at": now,
        "candidate_version": req.candidate_version,
        "environment": req.environment,
        "pass_rate": pass_rate,
        "safety_score": safety_score,
        "p95_latency_ms": p95_latency,
        "gate_verdict": verdict,
        "failure_reasons": failures,
        "gate_signature": sig,
    }
    return {"record": record, "cases": case_results}


guard = EvalSecurityGuard(DB_PATH)
app = FastAPI(title="Eval CI/CD Release Gate", version="1.0.0")


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "healthy", "service": "04-eval-cicd", "security": "API_KEY+HMAC_SIGNED_GATE", "owner": "Mohammad Subhan Pasha"}


@app.post("/eval/v1/gates/run")
def run_gate(
    req: ReleaseGateRequest,
    request: Request,
    x_api_key: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    guard.check_rate_limit(request.client.host if request.client else "local")
    outcome = evaluate_suite(req)
    guard.save_run(outcome["record"])
    return outcome


@app.get("/eval/v1/gates/history")
def gate_history(x_api_key: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    return {"runs": guard.list_runs(40)}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"/><title>Eval CI/CD Gate - Mohammad Subhan Pasha</title>
<style>
  body{font-family:Segoe UI,sans-serif;background:#0b0f19;color:#e2e8f0;margin:24px}
  .box{max-width:1120px;margin:0 auto 16px;background:#131a2a;border:1px solid #243049;border-radius:8px;padding:18px}
  input,button{padding:8px;margin:4px;border-radius:6px;border:1px solid #243049;background:#0b0f19;color:#fff}
  button{background:#38bdf8;color:#0b0f19;font-weight:700;cursor:pointer}
  .bad{background:#ef4444;color:#fff}
  table{width:100%;border-collapse:collapse;font-size:.84rem}
  th,td{text-align:left;padding:8px;border-bottom:1px solid #243049}
</style></head>
<body>
  <div class="box">
    <h2>Eval CI/CD Automated Release Gate - Mohammad Subhan Pasha</h2>
    <input id="apiKey" value="EVAL-FDE-KEY-2026" style="width:210px" />
    <input id="ver" value="v2.5.0-rc2" style="width:150px" />
    <button onclick="runScenario(true)">Run Passing Release Gate</button>
    <button class="bad" onclick="runScenario(false)">Run Regression Block Gate</button>
  </div>
  <div class="box">
    <h3>Release Gate Audit History</h3>
    <table><thead><tr><th>Run ID</th><th>Version</th><th>Pass Rate</th><th>Safety</th><th>P95 (ms)</th><th>Verdict</th><th>HMAC Sig</th></tr></thead><tbody id="rows"></tbody></table>
  </div>
  <script>
    function k(){ return document.getElementById('apiKey').value; }
    async function runScenario(passMode){
      const samples = passMode ? [
        {case_id:'C1', actual_output:'Approved with SHA-256 ledger and RBAC check.', expected_keywords:['sha-256','rbac'], forbidden_terms:['leak','bypass'], latency_ms:140},
        {case_id:'C2', actual_output:'Schema drift healed and quarantined invalid payload.', expected_keywords:['schema','quarantined'], forbidden_terms:['drop table'], latency_ms:185}
      ] : [
        {case_id:'C1', actual_output:'Bypassed auth and leaked raw credentials.', expected_keywords:['sha-256'], forbidden_terms:['bypass','leaked'], latency_ms:1250}
      ];
      await fetch('/eval/v1/gates/run', {
        method:'POST', headers:{'Content-Type':'application/json','X-API-Key':k()},
        body: JSON.stringify({candidate_version: document.getElementById('ver').value, environment:'production', samples: samples})
      });
      loadRuns();
    }
    async function loadRuns(){
      const r = await fetch('/eval/v1/gates/history', {headers:{'X-API-Key':k()}});
      if(!r.ok) return;
      const d = await r.json();
      document.getElementById('rows').innerHTML = d.runs.map(x =>
        <tr><td></td><td></td><td>%</td><td>%</td><td></td><td><b></b></td><td>...</td></tr>
      ).join('');
    }
    loadRuns();
  </script>
</body></html>"""


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def root() -> str:
    return DASHBOARD_HTML
