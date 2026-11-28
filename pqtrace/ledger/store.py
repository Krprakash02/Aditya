"""Per-validator append-only block store (SQLite) and consensus safety state."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from ..util import canonical


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._lk = threading.Lock()
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, hash TEXT NOT NULL, block TEXT NOT NULL, qc TEXT NOT NULL)"
        )
        self._db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")

    def append(self, height: int, bhash: str, block: dict, qc: dict) -> None:
        with self._lk:
            self._db.execute(
                "INSERT INTO blocks (height, hash, block, qc) VALUES (?, ?, ?, ?)",
                (height, bhash, canonical(block).decode(), canonical(qc).decode()),
            )

    def blocks(self, start: int = 1, end: int | None = None) -> list[tuple[int, str, dict, dict]]:
        with self._lk:
            q = "SELECT height, hash, block, qc FROM blocks WHERE height >= ?"
            args: list = [start]
            if end is not None:
                q += " AND height <= ?"
                args.append(end)
            rows = self._db.execute(q + " ORDER BY height", args).fetchall()
        return [(h, bh, json.loads(b), json.loads(qc)) for h, bh, b, qc in rows]

    def height(self) -> int:
        with self._lk:
            r = self._db.execute("SELECT MAX(height) FROM blocks").fetchone()
        return r[0] or 0

    def truncate_from(self, height: int) -> None:
        with self._lk:
            self._db.execute("DELETE FROM blocks WHERE height >= ?", (height,))

    def get_meta(self, key: str, default=None):
        with self._lk:
            r = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return json.loads(r[0]) if r else default

    def set_meta(self, key: str, value) -> None:
        with self._lk:
            self._db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, json.dumps(value)))

    def close(self) -> None:
        self._db.close()
