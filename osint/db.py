"""SQLite persistence for runs, tool invocations, and normalized findings."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    target_json TEXT NOT NULL,
    config_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tool_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    vector TEXT NOT NULL,
    tool TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    returncode INTEGER,
    command TEXT,
    duration_ms INTEGER,
    error TEXT,
    raw_path TEXT,
    started_at TEXT,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    vector TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    url TEXT,
    confidence REAL NOT NULL,
    confidence_reason TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_kind ON findings(kind);
CREATE INDEX IF NOT EXISTS idx_tool_runs_run ON tool_runs(run_id);
"""


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.commit()
            self._conn.close()

    def create_run(
        self, run_id: str, started_at: str, target_json: dict[str, Any], config_json: dict[str, Any]
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO runs(run_id, started_at, status, target_json, config_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    run_id,
                    started_at,
                    "running",
                    json.dumps(target_json, ensure_ascii=False),
                    json.dumps(config_json, ensure_ascii=False),
                ),
            )
            self._conn.commit()

    def finish_run(self, run_id: str, finished_at: str, status: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET finished_at = ?, status = ? WHERE run_id = ?",
                (finished_at, status, run_id),
            )
            self._conn.commit()

    def add_tool_run(
        self,
        *,
        run_id: str,
        vector: str,
        tool: str,
        status: str,
        attempts: int = 0,
        returncode: int | None = None,
        command: str | None = None,
        duration_ms: int | None = None,
        error: str | None = None,
        raw_path: str | None = None,
        started_at: str | None = None,
        finished_at: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO tool_runs(run_id, vector, tool, status, attempts, returncode, command, "
                "duration_ms, error, raw_path, started_at, finished_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id, vector, tool, status, attempts, returncode, command,
                    duration_ms, error, raw_path, started_at, finished_at,
                ),
            )
            self._conn.commit()

    def add_finding(
        self,
        *,
        run_id: str,
        vector: str,
        source_tool: str,
        kind: str,
        value: str,
        confidence: float,
        confidence_reason: str,
        url: str | None = None,
        details: dict[str, Any] | None = None,
        created_at: str,
    ) -> None:
        confidence = max(0.0, min(1.0, float(confidence)))
        with self._lock:
            self._conn.execute(
                "INSERT INTO findings(run_id, vector, source_tool, kind, value, url, confidence, "
                "confidence_reason, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id, vector, source_tool, kind, str(value)[:8000], url,
                    confidence, confidence_reason, json.dumps(details or {}, ensure_ascii=False, default=str),
                    created_at,
                ),
            )
            self._conn.commit()

    def query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, params).fetchall())
