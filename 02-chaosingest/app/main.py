# Copyright (c) 2026 Mohammad Subhan Pasha. All Rights Reserved.
# Module 02: ChaosIngest - Self-Healing Schema Drift & Dead-Letter Quarantine Pipeline
import hashlib
import hmac
import json
import re
import sqlite3
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

API_KEY_SECRET = "CHAOS-FDE-KEY-2026"
HMAC_SIGNING_SECRET = b"CHAOS-HMAC-SIG-SECRET-2026"
DB_PATH = Path("data/chaosingest.db")
MAX_PAYLOAD_BYTES = 65536
RATE_LIMIT_PER_MIN = 120


class SecurityGuard:
    """Top-Level Enterprise Security: API Key Auth, HMAC-SHA256 Payload Verification, and Rate Limiting."""

    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def check_rate_limit(self, client_id: str) -> None:
        now = time.time()
        window = self._hits[client_id]
        while window and now - window[0] > 60.0:
            window.popleft()
        if len(window) >= RATE_LIMIT_PER_MIN:
            raise HTTPException(status_code=429, detail="Rate limit exceeded (120 req/min)")
        window.append(now)

    @staticmethod
    def verify_api_key(x_api_key: Optional[str]) -> str:
        if not x_api_key or not hmac.compare_digest(x_api_key.strip(), API_KEY_SECRET):
            raise HTTPException(status_code=401, detail="Unauthorized: Missing or invalid X-API-Key")
        return "authorized-fde-client"

    @staticmethod
    def compute_signature(payload_bytes: bytes) -> str:
        return hmac.new(HMAC_SIGNING_SECRET, payload_bytes, hashlib.sha256).hexdigest()

    @classmethod
    def verify_hmac(cls, payload_bytes: bytes, x_signature: Optional[str]) -> bool:
        if not x_signature:
            return False
        expected = cls.compute_signature(payload_bytes)
        return hmac.compare_digest(expected, x_signature.strip().lower())


class ChaosStorage:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS canonical_records (
                event_id TEXT PRIMARY KEY,
                ingested_at TEXT NOT NULL,
                source_system TEXT NOT NULL,
                customer_id TEXT NOT NULL,
                amount_inr REAL NOT NULL,
                currency TEXT NOT NULL,
                status TEXT NOT NULL,
                healed_fields_json TEXT NOT NULL,
                payload_hash TEXT NOT NULL
            )""")
            c.execute("""CREATE TABLE IF NOT EXISTS dead_letter_quarantine (
                dlq_id TEXT PRIMARY KEY,
                quarantined_at TEXT NOT NULL,
                source_system TEXT NOT NULL,
                reason TEXT NOT NULL,
                raw_payload_json TEXT NOT NULL,
                replayed INTEGER NOT NULL DEFAULT 0
            )""")

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def insert_canonical(self, rec: Dict[str, Any]) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO canonical_records VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    rec["event_id"], rec["ingested_at"], rec["source_system"],
                    rec["customer_id"], rec["amount_inr"], rec["currency"],
                    rec["status"], json.dumps(rec["healed_fields"]), rec["payload_hash"],
                ),
            )

    def insert_dlq(self, source_system: str, reason: str, raw_payload: Dict[str, Any]) -> str:
        dlq_id = f"dlq_{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            c.execute(
                "INSERT INTO dead_letter_quarantine VALUES (?,?,?,?,?,0)",
                (dlq_id, now, source_system, reason, json.dumps(raw_payload)),
            )
        return dlq_id

    def get_dlq_item(self, dlq_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            row = c.execute("SELECT * FROM dead_letter_quarantine WHERE dlq_id=?", (dlq_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["raw_payload"] = json.loads(d.pop("raw_payload_json"))
            return d

    def mark_dlq_replayed(self, dlq_id: str) -> None:
        with self._conn() as c:
            c.execute("UPDATE dead_letter_quarantine SET replayed=1 WHERE dlq_id=?", (dlq_id,))

    def list_canonical(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM canonical_records ORDER BY ingested_at DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["healed_fields"] = json.loads(d.pop("healed_fields_json"))
                out.append(d)
            return out

    def list_dlq(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM dead_letter_quarantine ORDER BY quarantined_at DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["raw_payload"] = json.loads(d.pop("raw_payload_json"))
                out.append(d)
            return out


class SelfHealingMapper:
    """Normalizes drifted vendor schemas into canonical enterprise schema or routes corrupt payloads to DLQ."""

    CUSTOMER_ALIASES = ("customer_id", "cust_id", "clientId", "user_id", "account_ref")
    AMOUNT_ALIASES = ("amount_inr", "amount", "txn_amount", "total_value", "amt")
    CURRENCY_ALIASES = ("currency", "ccy", "curr")
    STATUS_ALIASES = ("status", "txn_status", "state")

    @classmethod
    def _pick(cls, payload: Dict[str, Any], aliases: Tuple[str, ...]) -> Tuple[Optional[Any], Optional[str]]:
        lower_map = {str(k).lower(): k for k in payload.keys()}
        for alias in aliases:
            if alias in payload and payload[alias] is not None:
                return payload[alias], alias
            if alias.lower() in lower_map:
                orig_k = lower_map[alias.lower()]
                if payload[orig_k] is not None:
                    return payload[orig_k], orig_k
        return None, None

    @staticmethod
    def _parse_amount(raw_val: Any) -> float:
        if isinstance(raw_val, (int, float)):
            return float(raw_val)
        cleaned = re.sub(r"[^0-9.-]", "", str(raw_val))
        if not cleaned or cleaned in {"-", "."}:
            raise ValueError(f"Unparseable amount: {raw_val!r}")
        return float(cleaned)

    @classmethod
    def heal(cls, payload: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], List[str], Optional[str]]:
        if not isinstance(payload, dict) or not payload:
            return None, [], "Empty or non-object payload"

        healed_notes: List[str] = []

        raw_cust, cust_key = cls._pick(payload, cls.CUSTOMER_ALIASES)
        if not raw_cust or not str(raw_cust).strip():
            return None, [], "Missing mandatory customer identifier across all known aliases"
        cust_id = str(raw_cust).strip().upper()
        if cust_key != "customer_id":
            healed_notes.append(f"mapped:{cust_key}->customer_id")

        raw_amt, amt_key = cls._pick(payload, cls.AMOUNT_ALIASES)
        if raw_amt is None:
            return None, [], "Missing mandatory transaction amount field"
        try:
            amt = cls._parse_amount(raw_amt)
        except ValueError as exc:
            return None, [], str(exc)
        if amt <= 0:
            return None, [], f"Invalid non-positive amount: {amt}"
        if amt_key != "amount_inr" or not isinstance(raw_amt, (int, float)):
            healed_notes.append(f"coerced:{amt_key}({raw_amt!r})->float")

        raw_ccy, ccy_key = cls._pick(payload, cls.CURRENCY_ALIASES)
        ccy = str(raw_ccy).strip().upper() if raw_ccy else "INR"
        if not raw_ccy:
            healed_notes.append("defaulted:currency->INR")
        elif ccy_key != "currency":
            healed_notes.append(f"mapped:{ccy_key}->currency")

        if ccy == "USD":
            amt_inr = round(amt * 84.0, 2)
            healed_notes.append(f"fx_converted:USD({amt})->INR({amt_inr})")
        elif ccy == "INR":
            amt_inr = round(amt, 2)
        else:
            return None, [], f"Unsupported currency code: {ccy}"

        raw_st, st_key = cls._pick(payload, cls.STATUS_ALIASES)
        status = str(raw_st).strip().upper() if raw_st else "SETTLED"
        if not raw_st:
            healed_notes.append("defaulted:status->SETTLED")
        elif st_key != "status":
            healed_notes.append(f"mapped:{st_key}->status")

        canonical = {
            "customer_id": cust_id,
            "amount_inr": amt_inr,
            "currency": "INR",
            "status": status,
        }
        return canonical, healed_notes, None


class IngestEnvelope(BaseModel):
    source_system: str = Field(default="partner-erp-webhook", min_length=2, max_length=64)
    payload: Dict[str, Any]


guard = SecurityGuard()
store = ChaosStorage(DB_PATH)
app = FastAPI(title="ChaosIngest Self-Healing Pipeline", version="1.0.0")


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "healthy", "service": "02-chaosingest", "security": "API_KEY+HMAC_SHA256", "owner": "Mohammad Subhan Pasha"}


@app.post("/ingest/v1/events")
async def ingest_event(
    request: Request,
    envelope: IngestEnvelope,
    x_api_key: Optional[str] = Header(default=None),
    x_signature: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    client_ip = request.client.host if request.client else "local"
    guard.check_rate_limit(client_ip)

    raw_bytes = await request.body()
    if len(raw_bytes) > MAX_PAYLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Payload exceeds 64KB security ceiling")

    hmac_verified = guard.verify_hmac(raw_bytes, x_signature)
    if x_signature is not None and not hmac_verified:
        raise HTTPException(status_code=401, detail="Security Violation: Invalid X-Signature HMAC-SHA256")

    canonical, healed_notes, error_reason = SelfHealingMapper.heal(envelope.payload)
    if error_reason or canonical is None:
        dlq_id = store.insert_dlq(envelope.source_system, error_reason or "Schema validation failure", envelope.payload)
        return {
            "outcome": "QUARANTINED_DLQ",
            "dlq_id": dlq_id,
            "reason": error_reason,
            "hmac_verified": hmac_verified,
        }

    event_id = f"chg_{uuid.uuid4().hex[:12]}"
    payload_hash = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode("utf-8")).hexdigest()
    record = {
        "event_id": event_id,
        "ingested_at": datetime.now(timezone.utc).isoformat(),
        "source_system": envelope.source_system,
        **canonical,
        "healed_fields": healed_notes,
        "payload_hash": payload_hash,
    }
    store.insert_canonical(record)
    return {
        "outcome": "HEALED_AND_INGESTED" if healed_notes else "INGESTED_CLEAN",
        "hmac_verified": hmac_verified,
        "record": record,
    }


@app.post("/ingest/v1/dlq/{dlq_id}/replay")
def replay_dlq(
    dlq_id: str,
    patched_payload: Dict[str, Any],
    x_api_key: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    item = store.get_dlq_item(dlq_id)
    if not item:
        raise HTTPException(status_code=404, detail="DLQ record not found")
    if item["replayed"]:
        raise HTTPException(status_code=409, detail="DLQ record already replayed")

    merged = {**item["raw_payload"], **patched_payload}
    canonical, healed_notes, error_reason = SelfHealingMapper.heal(merged)
    if error_reason or canonical is None:
        raise HTTPException(status_code=422, detail=f"Replay failed validation: {error_reason}")

    event_id = f"chg_{uuid.uuid4().hex[:12]}"
    payload_hash = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode("utf-8")).hexdigest()
    record = {
        "event_id": event_id,
        "ingested_at": datetime.now(timezone.utc).isoformat(),
        "source_system": item["source_system"],
        **canonical,
        "healed_fields": healed_notes + [f"replayed_from:{dlq_id}"],
        "payload_hash": payload_hash,
    }
    store.insert_canonical(record)
    store.mark_dlq_replayed(dlq_id)
    return {"outcome": "REPLAYED_AND_INGESTED", "record": record}


@app.get("/ingest/v1/state")
def get_state(x_api_key: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    guard.verify_api_key(x_api_key)
    return {"canonical": store.list_canonical(50), "dlq": store.list_dlq(50)}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"/><title>ChaosIngest Console - Mohammad Subhan Pasha</title>
<style>
  body{font-family:Segoe UI,sans-serif;background:#0b0f19;color:#e2e8f0;margin:24px}
  .box{max-width:1120px;margin:0 auto 16px;background:#131a2a;border:1px solid #243049;border-radius:8px;padding:18px}
  input,textarea,button{padding:8px;margin:4px;border-radius:6px;border:1px solid #243049;background:#0b0f19;color:#fff}
  button{background:#38bdf8;color:#0b0f19;font-weight:700;cursor:pointer}
  .warn{background:#f59e0b}
  table{width:100%;border-collapse:collapse;font-size:.84rem}
  th,td{text-align:left;padding:8px;border-bottom:1px solid #243049}
  .badge{padding:2px 8px;border-radius:4px;background:#1e293b;color:#38bdf8;font-size:.75rem}
</style></head>
<body>
  <div class="box">
    <h2>ChaosIngest Self-Healing Pipeline (Secured) - Mohammad Subhan Pasha</h2>
    <p>Security Active: <b>X-API-Key</b> + <b>HMAC-SHA256 Payload Guard</b> + <b>DLQ Quarantine</b></p>
    <input id="apiKey" value="CHAOS-FDE-KEY-2026" style="width:220px" />
    <button onclick="sendDrifted()">Test Drifted Schema (Auto-Heal)</button>
    <button class="warn" onclick="sendCorrupt()">Test Corrupt Payload (DLQ Quarantine)</button>
  </div>
  <div class="box">
    <h3>Canonical Healed Records</h3>
    <table><thead><tr><th>Event ID</th><th>Customer</th><th>INR</th><th>Healed Transformations</th><th>SHA-256 Hash</th></tr></thead><tbody id="okRows"></tbody></table>
  </div>
  <div class="box">
    <h3>Dead-Letter Quarantine (DLQ)</h3>
    <table><thead><tr><th>DLQ ID</th><th>Source</th><th>Quarantine Reason</th><th>Status</th></tr></thead><tbody id="dlqRows"></tbody></table>
  </div>
  <script>
    function key(){ return document.getElementById('apiKey').value; }
    async function sendDrifted(){
      await fetch('/ingest/v1/events', {
        method:'POST', headers:{'Content-Type':'application/json','X-API-Key':key()},
        body: JSON.stringify({source_system:'legacy-sap-erp', payload:{clientId:'cust-9921', txn_amount:',250.50', ccy:'usd'}})
      });
      refresh();
    }
    async function sendCorrupt(){
      await fetch('/ingest/v1/events', {
        method:'POST', headers:{'Content-Type':'application/json','X-API-Key':key()},
        body: JSON.stringify({source_system:'broken-webhook', payload:{amount:'INVALID_NUMBER'}})
      });
      refresh();
    }
    async function refresh(){
      const r = await fetch('/ingest/v1/state', {headers:{'X-API-Key':key()}});
      if(!r.ok){ alert('Unauthorized API Key'); return; }
      const d = await r.json();
      document.getElementById('okRows').innerHTML = d.canonical.map(x =>
        <tr><td></td><td></td><td></td><td><span class="badge"></span></td><td>...</td></tr>
      ).join('');
      document.getElementById('dlqRows').innerHTML = d.dlq.map(x =>
        <tr><td></td><td></td><td></td><td></td></tr>
      ).join('');
    }
    refresh();
  </script>
</body></html>"""


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def root() -> str:
    return DASHBOARD_HTML
