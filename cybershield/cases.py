"""Case management and evidence documentation with chain of custody."""

from __future__ import annotations

import hashlib
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from .config import Settings
from .security import BANK_OFFICER, DISTRICT_OFFICER, STATE_OFFICER, Principal, case_scope
from .storage import Database, unpipe

CASE_STATUSES = ["OPEN", "UNDER_INVESTIGATION", "FUNDS_FROZEN", "ARREST_MADE", "CLOSED"]
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_filename(name: str) -> str:
    name = Path(name or "evidence.bin").name
    return (_SAFE.sub("_", name).strip("._") or "evidence.bin")[:120]


class CaseService:
    def __init__(self, db: Database, settings: Settings):
        self.db, self.settings = db, settings

    def visible(self, p: Principal, case_id: int) -> dict | None:
        clause, params = case_scope(p)
        return self.db.one(f"SELECT * FROM cases WHERE id=? AND {clause}", (case_id, *params))

    def list(self, p: Principal, status: str | None = None, limit: int = 200) -> list[dict]:
        clause, params = case_scope(p)
        sql = f"SELECT * FROM cases WHERE {clause}"
        if status:
            sql += " AND status=?"
            params = [*params, status]
        return self.db.all(sql + " ORDER BY updated_at DESC LIMIT ?", (*params, limit))

    def create(self, p: Principal, title: str, alert: dict | None = None) -> dict:
        now = time.time()
        state = district = bank = None
        if alert:
            states, districts = unpipe(alert.get("target_states")), unpipe(alert.get("target_districts"))
            state, district, bank = (states or [None])[0], (districts or [None])[0], alert.get("bank_code")
        # A case always sits inside the creator's own jurisdiction.
        if p.role == STATE_OFFICER:
            state = p.state_code
            if district and not district.startswith(f"{p.state_code}-"):
                district = None
        elif p.role == DISTRICT_OFFICER:
            state, district = p.state_code, p.district_code
        elif p.role == BANK_OFFICER:
            bank = p.bank_code
        cid = self.db.insert("cases", {
            "ref": None, "title": title[:200], "status": "OPEN", "alert_id": alert["id"] if alert else None,
            "state_code": state, "district_code": district, "bank_code": bank, "created_by": p.username,
            "assigned_to": p.username, "created_at": now, "updated_at": now,
        })
        ref = f"CS-{datetime.fromtimestamp(now, timezone.utc):%Y%m%d}-{cid:05d}"
        self.db.execute("UPDATE cases SET ref=? WHERE id=?", (ref, cid))
        if alert:
            self.db.insert("alert_actions", {"alert_id": alert["id"], "username": p.username, "action": "CASE_OPENED",
                                             "note": ref, "created_at": now})
        return self.db.one("SELECT * FROM cases WHERE id=?", (cid,))

    def detail(self, case_id: int) -> dict:
        case = self.db.one("SELECT * FROM cases WHERE id=?", (case_id,))
        case["notes"] = self.db.all("SELECT * FROM case_notes WHERE case_id=? ORDER BY created_at", (case_id,))
        case["evidence"] = self.db.all("SELECT id, filename, content_type, size, sha256, description, uploaded_by, uploaded_at "
                                       "FROM evidence WHERE case_id=? ORDER BY uploaded_at", (case_id,))
        for e in case["evidence"]:
            e["custody"] = self.db.all("SELECT actor, action, detail, sha256_observed, created_at FROM custody_log "
                                       "WHERE evidence_id=? ORDER BY id", (e["id"],))
        return case

    def update_status(self, case_id: int, status: str, assigned_to: str | None = None) -> None:
        if status not in CASE_STATUSES:
            raise ValueError(f"status must be one of {CASE_STATUSES}")
        self.db.execute("UPDATE cases SET status=?, assigned_to=COALESCE(?, assigned_to), updated_at=? WHERE id=?",
                        (status, assigned_to, time.time(), case_id))

    def add_note(self, p: Principal, case_id: int, body: str) -> dict:
        now = time.time()
        nid = self.db.insert("case_notes", {"case_id": case_id, "author": p.username, "body": body[:10_000], "created_at": now})
        self.db.execute("UPDATE cases SET updated_at=? WHERE id=?", (now, case_id))
        return self.db.one("SELECT * FROM case_notes WHERE id=?", (nid,))

    # ------------------------------------------------------------------ evidence
    def add_evidence(self, p: Principal, case_id: int, filename: str, content_type: str, data: bytes, description: str) -> dict:
        if len(data) > self.settings.max_evidence_mb * 1024 * 1024:
            raise ValueError(f"evidence larger than {self.settings.max_evidence_mb} MB")
        digest = hashlib.sha256(data).hexdigest()
        folder = self.settings.evidence_dir / digest[:2]
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / digest  # content-addressed: identical files deduplicate, names can't traverse paths
        if not path.exists():
            path.write_bytes(data)
            path.chmod(0o440)
        now = time.time()
        eid = self.db.insert("evidence", {
            "case_id": case_id, "filename": safe_filename(filename), "content_type": (content_type or "application/octet-stream")[:100],
            "size": len(data), "sha256": digest, "storage_path": str(path.relative_to(self.settings.evidence_dir)),
            "description": (description or "")[:2000], "uploaded_by": p.username, "uploaded_at": now,
        })
        self._custody(eid, p, "UPLOADED", f"{len(data)} bytes", digest)
        self.db.execute("UPDATE cases SET updated_at=? WHERE id=?", (now, case_id))
        return self.db.one("SELECT id, filename, content_type, size, sha256, description, uploaded_by, uploaded_at FROM evidence WHERE id=?", (eid,))

    def evidence_row(self, evidence_id: int) -> dict | None:
        return self.db.one("SELECT * FROM evidence WHERE id=?", (evidence_id,))

    def read_evidence(self, p: Principal, ev: dict) -> bytes:
        data = (self.settings.evidence_dir / ev["storage_path"]).read_bytes()
        observed = hashlib.sha256(data).hexdigest()
        self._custody(ev["id"], p, "DOWNLOADED", "integrity ok" if observed == ev["sha256"] else "HASH MISMATCH", observed)
        return data

    def verify_evidence(self, p: Principal, ev: dict) -> dict:
        path = self.settings.evidence_dir / ev["storage_path"]
        observed = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None
        intact = observed == ev["sha256"]
        self._custody(ev["id"], p, "VERIFIED", "intact" if intact else "TAMPERED_OR_MISSING", observed)
        return {"evidence_id": ev["id"], "recorded_sha256": ev["sha256"], "observed_sha256": observed, "intact": intact}

    def _custody(self, evidence_id: int, p: Principal, action: str, detail: str, digest: str | None) -> None:
        self.db.insert("custody_log", {"evidence_id": evidence_id, "actor": p.username, "action": action, "detail": detail,
                                       "sha256_observed": digest, "created_at": time.time()})
