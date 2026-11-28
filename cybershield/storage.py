"""SQLite persistence. A single serialized connection keeps the prototype dependency-free;
the SQL is portable to PostgreSQL/PostGIS for production scale."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, full_name TEXT, role TEXT NOT NULL,
  state_code TEXT, district_code TEXT, bank_code TEXT, phone TEXT, email TEXT,
  password_hash TEXT NOT NULL, active INTEGER DEFAULT 1, created_at REAL);
CREATE TABLE IF NOT EXISTS api_keys(
  id INTEGER PRIMARY KEY, name TEXT, key_hash TEXT UNIQUE, role TEXT, bank_code TEXT,
  state_code TEXT, active INTEGER DEFAULT 1, created_at REAL);
CREATE TABLE IF NOT EXISTS complaints(
  complaint_id TEXT PRIMARY KEY, fraud_time REAL, complaint_time REAL, victim_district TEXT,
  victim_state TEXT, category TEXT, amount REAL, payment_mode TEXT, beneficiary_account TEXT,
  beneficiary_bank TEXT, suspect_phone TEXT, prediction TEXT, prior_vec TEXT, dist_vec TEXT,
  source TEXT DEFAULT 'history', ingested_at REAL);
CREATE INDEX IF NOT EXISTS ix_c_time ON complaints(complaint_time);
CREATE INDEX IF NOT EXISTS ix_c_acct ON complaints(beneficiary_account);
CREATE TABLE IF NOT EXISTS withdrawals(
  withdrawal_id TEXT PRIMARY KEY, complaint_id TEXT, account_no TEXT, point_id TEXT, district TEXT,
  state TEXT, lat REAL, lon REAL, channel TEXT, amount REAL, withdrawal_time REAL, observed_time REAL,
  source TEXT DEFAULT 'history');
CREATE INDEX IF NOT EXISTS ix_w_time ON withdrawals(withdrawal_time);
CREATE INDEX IF NOT EXISTS ix_w_district ON withdrawals(district, withdrawal_time);
CREATE INDEX IF NOT EXISTS ix_w_complaint ON withdrawals(complaint_id);
CREATE TABLE IF NOT EXISTS accounts(
  account_no TEXT PRIMARY KEY, bank TEXT, branch_district TEXT, devices TEXT, phones TEXT,
  opened_at REAL, source TEXT DEFAULT 'history');
CREATE TABLE IF NOT EXISTS cash_points(
  point_id TEXT PRIMARY KEY, district TEXT, state TEXT, lat REAL, lon REAL, kind TEXT, bank TEXT);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, ref TEXT UNIQUE, type TEXT, severity TEXT, status TEXT, title TEXT,
  summary TEXT, payload TEXT, complaint_ids TEXT, account_no TEXT, bank_code TEXT,
  target_states TEXT, target_districts TEXT, dedup_key TEXT, outcome TEXT,
  created_at REAL, updated_at REAL, acknowledged_by TEXT, acknowledged_at REAL, assigned_to TEXT);
CREATE INDEX IF NOT EXISTS ix_a_created ON alerts(created_at);
CREATE INDEX IF NOT EXISTS ix_a_dedup ON alerts(dedup_key);
CREATE TABLE IF NOT EXISTS alert_actions(
  id INTEGER PRIMARY KEY, alert_id INTEGER, username TEXT, action TEXT, note TEXT, created_at REAL);
CREATE TABLE IF NOT EXISTS deliveries(
  id INTEGER PRIMARY KEY, alert_id INTEGER, channel TEXT, recipient TEXT, address TEXT, status TEXT,
  attempts INTEGER DEFAULT 0, provider TEXT, subject TEXT, body TEXT, error TEXT, created_at REAL, sent_at REAL);
CREATE INDEX IF NOT EXISTS ix_d_alert ON deliveries(alert_id);
CREATE TABLE IF NOT EXISTS org_endpoints(
  id INTEGER PRIMARY KEY, org_type TEXT, org_code TEXT, channel TEXT, target TEXT, secret TEXT,
  min_severity TEXT DEFAULT 'MEDIUM', active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY, ref TEXT UNIQUE, title TEXT, status TEXT, alert_id INTEGER,
  state_code TEXT, district_code TEXT, bank_code TEXT, created_by TEXT, assigned_to TEXT,
  created_at REAL, updated_at REAL);
CREATE TABLE IF NOT EXISTS case_notes(
  id INTEGER PRIMARY KEY, case_id INTEGER, author TEXT, body TEXT, created_at REAL);
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY, case_id INTEGER, filename TEXT, content_type TEXT, size INTEGER,
  sha256 TEXT, storage_path TEXT, description TEXT, uploaded_by TEXT, uploaded_at REAL);
CREATE TABLE IF NOT EXISTS custody_log(
  id INTEGER PRIMARY KEY, evidence_id INTEGER, actor TEXT, action TEXT, detail TEXT,
  sha256_observed TEXT, created_at REAL);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, ts REAL, username TEXT, role TEXT, action TEXT, resource TEXT,
  detail TEXT, ip TEXT, prev_hash TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
"""


class Database:
    def __init__(self, path: Path | str):
        self.path = str(path)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)

    def execute(self, sql: str, params=()) -> sqlite3.Cursor:
        with self._lock:
            return self.conn.execute(sql, params)

    def executemany(self, sql: str, rows) -> None:
        with self._lock:
            self.conn.execute("BEGIN")
            try:
                self.conn.executemany(sql, rows)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

    def insert(self, table: str, row: dict) -> int:
        cols = ",".join(row)
        qs = ",".join("?" for _ in row)
        with self._lock:
            cur = self.conn.execute(f"INSERT INTO {table}({cols}) VALUES({qs})", tuple(row.values()))
            return int(cur.lastrowid)

    def all(self, sql: str, params=()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params=()) -> dict | None:
        with self._lock:
            r = self.conn.execute(sql, params).fetchone()
            return dict(r) if r else None

    def scalar(self, sql: str, params=()):
        with self._lock:
            r = self.conn.execute(sql, params).fetchone()
            return r[0] if r else None

    def transaction(self):
        return _Tx(self)

    def get_meta(self, key: str, default=None):
        v = self.scalar("SELECT value FROM meta WHERE key=?", (key,))
        return json.loads(v) if v is not None else default

    def set_meta(self, key: str, value) -> None:
        self.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (key, json.dumps(value)))

    def close(self) -> None:
        with self._lock:
            self.conn.close()


class _Tx:
    def __init__(self, db: Database):
        self.db = db

    def __enter__(self):
        self.db._lock.acquire()
        self.db.conn.execute("BEGIN")
        return self.db

    def __exit__(self, exc_type, exc, tb):
        try:
            self.db.conn.execute("ROLLBACK" if exc_type else "COMMIT")
        finally:
            self.db._lock.release()
        return False


def pipe(values) -> str:
    """Encode a list as '|A|B|' so scoped LIKE '%|A|%' queries are exact-match."""
    vals = [v for v in values if v]
    return "|" + "|".join(vals) + "|" if vals else ""


def unpipe(value: str | None) -> list[str]:
    return [v for v in (value or "").split("|") if v]
