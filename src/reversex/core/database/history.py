"""
ReverseExe Local SQLite Analysis History Store
Stores metadata, hashes, format, and triage metrics for every locally analyzed binary.
All data remains 100% local in ~/.reverseexe_data/reverseexe_local.db (SQLite WAL mode).
"""

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import List, Dict, Any, Iterator


DEFAULT_DB_DIR = os.path.join(os.path.expanduser("~"), ".reverseexe_data")
DEFAULT_DB_PATH = os.path.join(DEFAULT_DB_DIR, "reverseexe_local.db")


class AnalysisHistoryStore:
    """Manages persistent local SQLite storage of completed binary analyses."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = db_path
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS analysis_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_path TEXT UNIQUE NOT NULL,
                    filename TEXT NOT NULL,
                    sha256 TEXT,
                    format_name TEXT,
                    architecture TEXT,
                    entropy REAL DEFAULT 0.0,
                    sections_count INTEGER DEFAULT 0,
                    imports_count INTEGER DEFAULT 0,
                    functions_count INTEGER DEFAULT 0,
                    analyzed_at TEXT NOT NULL
                )
            """)
            conn.commit()

    def record_analysis(
        self,
        file_path: str,
        filename: str,
        sha256: str = "",
        format_name: str = "",
        architecture: str = "",
        entropy: float = 0.0,
        sections_count: int = 0,
        imports_count: int = 0,
        functions_count: int = 0,
    ) -> None:
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO analysis_history (
                    file_path, filename, sha256, format_name, architecture,
                    entropy, sections_count, imports_count, functions_count, analyzed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_path) DO UPDATE SET
                    filename=excluded.filename,
                    sha256=excluded.sha256,
                    format_name=excluded.format_name,
                    architecture=excluded.architecture,
                    entropy=excluded.entropy,
                    sections_count=excluded.sections_count,
                    imports_count=excluded.imports_count,
                    functions_count=excluded.functions_count,
                    analyzed_at=excluded.analyzed_at
                """,
                (
                    file_path,
                    filename,
                    sha256,
                    format_name,
                    architecture,
                    float(entropy),
                    int(sections_count),
                    int(imports_count),
                    int(functions_count),
                    now_iso,
                ),
            )
            conn.commit()

    def get_recent(self, limit: int = 8) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM analysis_history ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            if os.path.exists(d["file_path"]):
                results.append(d)
        return results

    def clear_history(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM analysis_history")
            conn.commit()
