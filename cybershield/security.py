"""Authentication, role/jurisdiction scoping, PII masking and tamper-evident audit logging."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import uuid
from dataclasses import asdict, dataclass

import jwt

from .storage import Database

I4C_ADMIN = "i4c_admin"
STATE_OFFICER = "state_officer"
DISTRICT_OFFICER = "district_officer"
BANK_OFFICER = "bank_officer"
INGEST_SERVICE = "ingest_service"
ROLES = {
    I4C_ADMIN: "I4C national coordinator",
    STATE_OFFICER: "State cyber cell officer",
    DISTRICT_OFFICER: "District / police-station investigator",
    BANK_OFFICER: "Bank / FI nodal officer",
    INGEST_SERVICE: "Machine integration (NCRP / CFCFRMS feed)",
}
LEA_ROLES = (I4C_ADMIN, STATE_OFFICER, DISTRICT_OFFICER)

PBKDF2_ROUNDS = 240_000


# ---------------------------------------------------------------------- passwords & keys
def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt_b64, hash_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt_b64), int(rounds))
        return hmac.compare_digest(dk, base64.b64decode(hash_b64))
    except (ValueError, TypeError):
        return False


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def new_api_key() -> str:
    return "csk_" + secrets.token_urlsafe(32)


# ---------------------------------------------------------------------- principals & tokens
@dataclass
class Principal:
    username: str
    role: str
    full_name: str = ""
    state_code: str | None = None
    district_code: str | None = None
    bank_code: str | None = None
    via: str = "jwt"

    @property
    def is_lea(self) -> bool:
        return self.role in LEA_ROLES

    @property
    def is_admin(self) -> bool:
        return self.role == I4C_ADMIN

    def public(self) -> dict:
        d = asdict(self)
        d["role_label"] = ROLES.get(self.role, self.role)
        return d


def create_token(p: Principal, secret: str, ttl_minutes: int, purpose: str = "access") -> str:
    now = int(time.time())
    claims = {
        "sub": p.username, "role": p.role, "name": p.full_name, "st": p.state_code, "di": p.district_code,
        "bk": p.bank_code, "iat": now, "exp": now + ttl_minutes * 60, "jti": uuid.uuid4().hex, "pur": purpose,
    }
    return jwt.encode(claims, secret, algorithm="HS256")


def decode_token(token: str, secret: str, purpose: str = "access") -> Principal:
    claims = jwt.decode(token, secret, algorithms=["HS256"], options={"require": ["exp", "sub", "role"]})
    if claims.get("pur", "access") != purpose:
        raise jwt.InvalidTokenError("wrong token purpose")
    return Principal(claims["sub"], claims["role"], claims.get("name", ""), claims.get("st"), claims.get("di"), claims.get("bk"))


class LoginThrottle:
    """Lock an account for 15 minutes after 5 failed attempts (brute-force protection)."""

    def __init__(self, max_failures: int = 5, window_s: float = 900):
        self.max, self.window = max_failures, window_s
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def blocked(self, username: str) -> bool:
        with self._lock:
            now = time.time()
            fails = [t for t in self._fails.get(username, []) if now - t < self.window]
            self._fails[username] = fails
            return len(fails) >= self.max

    def fail(self, username: str) -> None:
        with self._lock:
            self._fails.setdefault(username, []).append(time.time())

    def reset(self, username: str) -> None:
        with self._lock:
            self._fails.pop(username, None)


# ---------------------------------------------------------------------- jurisdiction scoping
def alert_scope(p: Principal, alias: str = "") -> tuple[str, list]:
    """SQL predicate limiting alerts to the principal's jurisdiction."""
    a = f"{alias}." if alias else ""
    if p.role == I4C_ADMIN:
        return "1=1", []
    if p.role == STATE_OFFICER:
        return f"{a}target_states LIKE ?", [f"%|{p.state_code}|%"]
    if p.role == DISTRICT_OFFICER:
        return f"{a}target_districts LIKE ?", [f"%|{p.district_code}|%"]
    if p.role == BANK_OFFICER:
        return f"{a}bank_code = ? AND {a}type IN ('WITHDRAWAL_FORECAST','MULE_NETWORK')", [p.bank_code]
    return "1=0", []


def case_scope(p: Principal, alias: str = "") -> tuple[str, list]:
    a = f"{alias}." if alias else ""
    if p.role == I4C_ADMIN:
        return "1=1", []
    if p.role == STATE_OFFICER:
        return f"{a}state_code = ?", [p.state_code]
    if p.role == DISTRICT_OFFICER:
        return f"{a}district_code = ?", [p.district_code]
    if p.role == BANK_OFFICER:
        return f"{a}bank_code = ?", [p.bank_code]
    return "1=0", []


def alert_visible(p: Principal, alert: dict) -> bool:
    if p.role == I4C_ADMIN:
        return True
    if p.role == STATE_OFFICER:
        return f"|{p.state_code}|" in (alert.get("target_states") or "")
    if p.role == DISTRICT_OFFICER:
        return f"|{p.district_code}|" in (alert.get("target_districts") or "")
    if p.role == BANK_OFFICER:
        return alert.get("bank_code") == p.bank_code and alert.get("type") in ("WITHDRAWAL_FORECAST", "MULE_NETWORK")
    return False


# ---------------------------------------------------------------------- masking
def mask_account(acct: str | None, keep: int = 4) -> str | None:
    if not acct:
        return acct
    if len(acct) <= keep + 4:
        return "X" * (len(acct) - keep) + acct[-keep:]
    return acct[:4] + "X" * (len(acct) - 4 - keep) + acct[-keep:]


def mask_identifier(value: str | None) -> str | None:
    if not value:
        return value
    return value[:3] + "…" + value[-3:] if len(value) > 8 else "…"


# ---------------------------------------------------------------------- audit
class AuditLog:
    """Append-only, hash-chained audit trail: each row commits to its predecessor so any
    deletion or edit breaks verification (useful when logs are produced in court)."""

    def __init__(self, db: Database):
        self.db = db
        self._lock = threading.Lock()

    def record(self, p: Principal | None, action: str, resource: str = "", detail=None, ip: str | None = None) -> None:
        with self._lock:
            prev = self.db.scalar("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1") or "GENESIS"
            ts = time.time()
            det = json.dumps(detail, sort_keys=True, default=str) if detail is not None else ""
            user = p.username if p else "anonymous"
            role = p.role if p else ""
            h = hashlib.sha256(f"{prev}|{ts:.6f}|{user}|{role}|{action}|{resource}|{det}|{ip or ''}".encode()).hexdigest()
            self.db.insert("audit_log", {"ts": ts, "username": user, "role": role, "action": action, "resource": resource,
                                         "detail": det, "ip": ip, "prev_hash": prev, "hash": h})

    def verify(self) -> dict:
        prev = "GENESIS"
        n = 0
        for r in self.db.all("SELECT * FROM audit_log ORDER BY id"):
            h = hashlib.sha256(f"{prev}|{r['ts']:.6f}|{r['username']}|{r['role']}|{r['action']}|{r['resource']}|"
                               f"{r['detail']}|{r['ip'] or ''}".encode()).hexdigest()
            if r["prev_hash"] != prev or r["hash"] != h:
                return {"intact": False, "broken_at_id": r["id"], "checked": n}
            prev = h
            n += 1
        return {"intact": True, "checked": n, "head": prev}
