"""Scan persistence repository supporting PostgreSQL (via SQLAlchemy) and SQLite fallback."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any


class ScanStore:
    """Stores completed/blocked/failed scan reports for auditing and API retrieval."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self.backend = "sqlite"
        self._lock = threading.Lock()
        self._sa_engine = None
        self._sa_table = None
        self._sqlite_path: Path | None = None

        if database_url.startswith(("postgres://", "postgresql://", "postgresql+psycopg://")):
            if self._init_postgres(database_url):
                return

        self._init_sqlite(database_url)

    def _init_postgres(self, url: str) -> bool:
        try:
            from sqlalchemy import Column, Float, Integer, MetaData, String, Table, Text, create_engine

            if url.startswith("postgres://"):
                normalized = "postgresql+psycopg://" + url.removeprefix("postgres://")
            elif url.startswith("postgresql://"):
                normalized = "postgresql+psycopg://" + url.removeprefix("postgresql://")
            else:
                normalized = url
            engine = create_engine(normalized, pool_pre_ping=True)
            metadata = MetaData()
            scans_table = Table(
                "rexss_scans",
                metadata,
                Column("scan_id", String(64), primary_key=True),
                Column("target_url", Text, nullable=False),
                Column("status", String(32), nullable=False),
                Column("vulnerability_found", Integer, nullable=False),
                Column("model_used", String(128), nullable=False),
                Column("latency_ms", Float, nullable=False),
                Column("created_at", String(64), nullable=False),
                Column("payload_json", Text, nullable=False),
            )
            metadata.create_all(engine)
            self._sa_engine = engine
            self._sa_table = scans_table
            self.backend = "postgresql"
            return True
        except Exception:
            return False

    def _init_sqlite(self, url: str) -> None:
        if url.startswith("sqlite:///"):
            raw_path = url.removeprefix("sqlite:///")
        else:
            raw_path = str(Path(__file__).resolve().parent / "data" / "scans.db")
        path = Path(raw_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._sqlite_path = path
        self.backend = "sqlite"

        with contextlib.closing(sqlite3.connect(self._sqlite_path)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rexss_scans (
                    scan_id TEXT PRIMARY KEY,
                    target_url TEXT NOT NULL,
                    status TEXT NOT NULL,
                    vulnerability_found INTEGER NOT NULL,
                    model_used TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save(self, scan_dict: dict[str, Any]) -> None:
        payload = json.dumps(scan_dict)
        row = {
            "scan_id": str(scan_dict["scan_id"]),
            "target_url": str(scan_dict["target_url"]),
            "status": str(scan_dict["status"]),
            "vulnerability_found": 1 if scan_dict.get("vulnerability_found") else 0,
            "model_used": str(scan_dict.get("model_used", "deterministic-only")),
            "latency_ms": float(scan_dict.get("latency_ms", 0.0)),
            "created_at": str(scan_dict.get("created_at", "")),
            "payload_json": payload,
        }

        if self._sa_engine is not None and self._sa_table is not None:
            with self._sa_engine.begin() as conn:
                conn.execute(self._sa_table.insert().values(**row))
            return

        assert self._sqlite_path is not None
        with self._lock, contextlib.closing(sqlite3.connect(self._sqlite_path)) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO rexss_scans
                (scan_id, target_url, status, vulnerability_found, model_used, latency_ms, created_at, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["scan_id"],
                    row["target_url"],
                    row["status"],
                    row["vulnerability_found"],
                    row["model_used"],
                    row["latency_ms"],
                    row["created_at"],
                    row["payload_json"],
                ),
            )
            conn.commit()

    def get(self, scan_id: str) -> dict[str, Any] | None:
        if self._sa_engine is not None and self._sa_table is not None:
            from sqlalchemy import select

            with self._sa_engine.connect() as conn:
                row = conn.execute(
                    select(self._sa_table.c.payload_json).where(self._sa_table.c.scan_id == scan_id)
                ).fetchone()
                return json.loads(row[0]) if row else None

        assert self._sqlite_path is not None
        with contextlib.closing(sqlite3.connect(self._sqlite_path)) as conn:
            row = conn.execute(
                "SELECT payload_json FROM rexss_scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            return json.loads(row[0]) if row else None

    def list_recent(self, limit: int = 25) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 100))
        if self._sa_engine is not None and self._sa_table is not None:
            from sqlalchemy import desc, select

            with self._sa_engine.connect() as conn:
                rows = conn.execute(
                    select(self._sa_table.c.payload_json)
                    .order_by(desc(self._sa_table.c.created_at))
                    .limit(safe_limit)
                ).fetchall()
                return [json.loads(r[0]) for r in rows]

        assert self._sqlite_path is not None
        with contextlib.closing(sqlite3.connect(self._sqlite_path)) as conn:
            rows = conn.execute(
                "SELECT payload_json FROM rexss_scans ORDER BY created_at DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
            return [json.loads(r[0]) for r in rows]
