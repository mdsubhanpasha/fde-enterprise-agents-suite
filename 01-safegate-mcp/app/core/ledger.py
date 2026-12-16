import hashlib, json, sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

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