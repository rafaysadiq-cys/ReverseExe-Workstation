"""
Unit Tests for ReverseX Database Manager & Relational Schema
"""

import os
import tempfile
import pytest
from sqlalchemy import text
from reversex.core.database.manager import DatabaseManager
from reversex.core.database.models import (
    ProjectModel,
    EvidenceItemModel,
    EvidenceHashModel,
    AuditLogModel,
)


@pytest.fixture
def temp_db():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test_project.db")
        manager = DatabaseManager(db_path)
        manager.initialize_schema()
        yield manager
        manager.close()


def test_database_initialization(temp_db):
    assert os.path.exists(temp_db.db_path)
    with temp_db.session_scope() as session:
        # Check SQLite journal mode
        result = session.execute(text("PRAGMA journal_mode")).fetchone()
        assert result[0].lower() == "wal"


def test_project_and_evidence_creation(temp_db):
    with temp_db.session_scope() as session:
        proj = ProjectModel(
            project_id="RX-PRJ-TEST01",
            case_number="CASE-2026-TEST",
            name="Unit Test Case",
            analyst_name="Test Analyst",
        )
        session.add(proj)

        ev = EvidenceItemModel(
            evidence_id="EV-TEST01",
            project_id="RX-PRJ-TEST01",
            original_filename="sample.exe",
            stored_path="C:\\test\\sample.exe",
            file_size=1024,
            detected_format="PE32+",
            architecture="x86_64",
            entropy=6.5,
        )
        session.add(ev)

        h = EvidenceHashModel(
            evidence_id="EV-TEST01",
            algorithm="SHA256",
            hash_value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        session.add(h)

    # Verify retrieval
    with temp_db.session_scope() as session:
        queried_proj = session.query(ProjectModel).filter_by(project_id="RX-PRJ-TEST01").first()
        assert queried_proj is not None
        assert len(queried_proj.evidence_items) == 1
        assert queried_proj.evidence_items[0].hashes[0].algorithm == "SHA256"


def test_analysis_history_store():
    import sys
    from reversex.core.database.history import AnalysisHistoryStore

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "history.db")
        store = AnalysisHistoryStore(db_path=db_path)
        assert store.get_recent() == []

        store.record_analysis(
            file_path=sys.executable,
            filename="python.exe",
            sha256="abcdef123456",
            format_name="PE32+ (Windows 64-bit)",
            architecture="x86_64 (64-bit)",
            entropy=6.3,
            sections_count=6,
            imports_count=44,
            functions_count=10,
        )
        items = store.get_recent()
        assert len(items) == 1
        assert items[0]["filename"] == "python.exe"
        assert items[0]["sections_count"] == 6

        store.clear_history()
        assert store.get_recent() == []
