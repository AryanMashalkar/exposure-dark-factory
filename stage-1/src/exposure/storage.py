"""Durable append-only log (SQLite, synchronous=FULL). Every write is fsynced
before the call returns, so a response is only sent after it is on disk."""
from __future__ import annotations

import json
import os
import sqlite3


class Storage:
    def __init__(self, data_dir: str):
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "exposure.db")
        self.db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY AUTOINCREMENT,"
            " kind TEXT NOT NULL, payload TEXT NOT NULL)"
        )

    def rows(self):
        cur = self.db.execute("SELECT kind, payload FROM log ORDER BY seq")
        for kind, payload in cur:
            yield kind, json.loads(payload)

    def append(self, kind: str, payload) -> None:
        self.db.execute(
            "INSERT INTO log(kind, payload) VALUES (?, ?)",
            (kind, json.dumps(payload, separators=(",", ":"))),
        )

    def replace_all(self, kind: str, payload) -> None:
        """Atomically drop the whole log and start over from one base record."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("DELETE FROM log")
            self.db.execute(
                "INSERT INTO log(kind, payload) VALUES (?, ?)",
                (kind, json.dumps(payload, separators=(",", ":"))),
            )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
