import sqlite3
import threading
import time
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    ts REAL NOT NULL,
    trace_id TEXT NOT NULL,
    user TEXT NOT NULL,
    stage TEXT NOT NULL,
    channel TEXT NOT NULL,
    type TEXT NOT NULL,
    token TEXT NOT NULL,
    detector TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL
);
"""


class Audit:
    def __init__(self, path: str | Path) -> None:
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.executescript(_SCHEMA)

    def record(
        self,
        trace_id: str,
        user: str,
        stage: str,
        channel: str,
        type: str = "",
        token: str = "",
        detector: str = "",
        action: str = "",
        reason: str = "",
    ) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    time.time(),
                    trace_id,
                    user,
                    stage,
                    channel,
                    type,
                    token,
                    detector,
                    action,
                    reason,
                ),
            )

    def rows(self) -> list[tuple[object, ...]]:
        with self._lock:
            return self._db.execute("SELECT * FROM events ORDER BY rowid").fetchall()
