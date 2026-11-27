"""
ReverseX Database Models
Normalized relational schema for investigation projects, forensic evidence,
disassembly artifacts, and Digital Behavior Twin entities.
"""

from datetime import datetime, timezone
from typing import Optional, List
from sqlalchemy import (
    Column,
    String,
    Integer,
    Float,
    DateTime,
    ForeignKey,
    Text,
    Boolean,
    Index,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def utc_now():
    return datetime.now(timezone.utc)


class ProjectModel(Base):
    __tablename__ = "projects"

    project_id = Column(String(64), primary_key=True)  # Format: RX-PRJ-<UUID>
    case_number = Column(String(64), nullable=False, index=True)
    name = Column(String(256), nullable=False)
    description = Column(Text, nullable=True)
    analyst_name = Column(String(128), nullable=False, default="Analyst")
    status = Column(String(32), nullable=False, default="active")  # active, archived, closed
    created_at = Column(DateTime, default=utc_now, nullable=False)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now, nullable=False)

    # Relationships
    evidence_items = relationship("EvidenceItemModel", back_populates="project", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLogModel", back_populates="project", cascade="all, delete-orphan")


class EvidenceItemModel(Base):
    __tablename__ = "evidence_items"

    evidence_id = Column(String(64), primary_key=True)  # Format: EV-<UUID>
    project_id = Column(String(64), ForeignKey("projects.project_id", ondelete="CASCADE"), nullable=False)
    original_filename = Column(String(512), nullable=False)
    stored_path = Column(String(1024), nullable=False)
    file_size = Column(Integer, nullable=False)
    detected_format = Column(String(64), nullable=False)  # PE32, PE32+, ELF64, MACHO, etc.
    architecture = Column(String(64), nullable=False)  # x86, x64, ARM, etc.
    entropy = Column(Float, nullable=False)
    is_read_only = Column(Boolean, default=True, nullable=False)
    acquisition_time = Column(DateTime, default=utc_now, nullable=False)

    # Relationships
    project = relationship("ProjectModel", back_populates="evidence_items")
    hashes = relationship("EvidenceHashModel", back_populates="evidence", cascade="all, delete-orphan")
    sections = relationship("SectionModel", back_populates="evidence", cascade="all, delete-orphan")
    imports = relationship("ImportModel", back_populates="evidence", cascade="all, delete-orphan")
    exports = relationship("ExportModel", back_populates="evidence", cascade="all, delete-orphan")
    functions = relationship("FunctionModel", back_populates="evidence", cascade="all, delete-orphan")
    findings = relationship("FindingModel", back_populates="evidence", cascade="all, delete-orphan")
    graph_nodes = relationship("GraphNodeModel", back_populates="evidence", cascade="all, delete-orphan")
    graph_edges = relationship("GraphEdgeModel", back_populates="evidence", cascade="all, delete-orphan")


class EvidenceHashModel(Base):
    __tablename__ = "evidence_hashes"

    hash_id = Column(Integer, primary_key=True, autoincrement=True)
    evidence_id = Column(String(64), ForeignKey("evidence_items.evidence_id", ondelete="CASCADE"), nullable=False)
    algorithm = Column(String(32), nullable=False)  # SHA256, SHA512, MD5, IMPHASH
    hash_value = Column(String(256), nullable=False, index=True)
    computed_at = Column(DateTime, default=utc_now, nullable=False)

    evidence = relationship("EvidenceItemModel", back_populates="hashes")


class SectionModel(Base):
    __tablename__ = "sections"

    section_id = Column(Integer, primary_key=True, autoincrement=True)
    evidence_id = Column(String(64), ForeignKey("evidence_items.evidence_id", ondelete="CASCADE"), nullable=False)
    name = Column(String(64), nullable=False)  # .text, .data, .rdata, etc.
    virtual_address = Column(Integer, nullable=False)
    virtual_size = Column(Integer, nullable=False)
    raw_size = Column(Integer, nullable=False)
    raw_offset = Column(Integer, nullable=False)
    entropy = Column(Float, nullable=False)
    characteristics = Column(Integer, nullable=False)
    is_executable = Column(Boolean, default=False, nullable=False)
    is_writable = Column(Boolean, default=False, nullable=False)

    evidence = relationship("EvidenceItemModel", back_populates="sections")


class ImportModel(Base):
    __tablename__ = "imports"

    import_id = Column(Integer, primary_key=True, autoincrement=True)
    evidence_id = Column(String(64), ForeignKey("evidence_items.evidence_id", ondelete="CASCADE"), nullable=False)
    library_name = Column(String(256), nullable=False, index=True)  # KERNEL32.dll
    function_name = Column(String(256), nullable=False, index=True)  # CreateFileW
    ordinal = Column(Integer, nullable=True)
    hint = Column(Integer, nullable=True)
    rva = Column(Integer, nullable=True)
    category = Column(String(64), nullable=True)  # Process, Filesystem, Network, Memory, Crypto

    evidence = relationship("EvidenceItemModel", back_populates="imports")


class ExportModel(Base):
    __tablename__ = "exports"

    export_id = Column(Integer, primary_key=True, autoincrement=True)
    evidence_id = Column(String(64), ForeignKey("evidence_items.evidence_id", ondelete="CASCADE"), nullable=False)
    function_name = Column(String(256), nullable=False)
    ordinal = Column(Integer, nullable=False)
    rva = Column(Integer, nullable=False)

    evidence = relationship("EvidenceItemModel", back_populates="exports")


class FunctionModel(Base):
    __tablename__ = "functions"

    function_id = Column(Integer, primary_key=True, autoincrement=True)
    evidence_id = Column(String(64), ForeignKey("evidence_items.evidence_id", ondelete="CASCADE"), nullable=False)
    start_rva = Column(Integer, nullable=False, index=True)
    end_rva = Column(Integer, nullable=False)
    name = Column(String(256), nullable=False)
    is_exported = Column(Boolean, default=False, nullable=False)
    is_entry_point = Column(Boolean, default=False, nullable=False)
    basic_block_count = Column(Integer, default=1, nullable=False)
    cyclomatic_complexity = Column(Integer, default=1, nullable=False)

    evidence = relationship("EvidenceItemModel", back_populates="functions")
    basic_blocks = relationship("BasicBlockModel", back_populates="function", cascade="all, delete-orphan")


class BasicBlockModel(Base):
    __tablename__ = "basic_blocks"

    block_id = Column(Integer, primary_key=True, autoincrement=True)
    function_id = Column(Integer, ForeignKey("functions.function_id", ondelete="CASCADE"), nullable=False)
    start_rva = Column(Integer, nullable=False)
    end_rva = Column(Integer, nullable=False)
    instruction_count = Column(Integer, nullable=False)

    function = relationship("FunctionModel", back_populates="basic_blocks")


class FindingModel(Base):
    __tablename__ = "findings"

    finding_id = Column(Integer, primary_key=True, autoincrement=True)
    evidence_id = Column(String(64), ForeignKey("evidence_items.evidence_id", ondelete="CASCADE"), nullable=False)
    category = Column(String(64), nullable=False)  # SuspiciousAPI, HighEntropy, Packer, MITRE
    title = Column(String(256), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(32), nullable=False)  # Informational, Low, Medium, High, Critical
    confidence = Column(String(32), nullable=False)  # Confirmed, Strong, Suspected
    mitre_technique = Column(String(64), nullable=True)  # T1055, etc.
    offset_ref = Column(Integer, nullable=True)

    evidence = relationship("EvidenceItemModel", back_populates="findings")


class GraphNodeModel(Base):
    __tablename__ = "graph_nodes"

    node_id = Column(String(128), primary_key=True)
    evidence_id = Column(String(64), ForeignKey("evidence_items.evidence_id", ondelete="CASCADE"), nullable=False)
    node_type = Column(String(64), nullable=False)  # Section, Import, Function, Event, Finding
    label = Column(String(256), nullable=False)
    metadata_json = Column(Text, nullable=True)

    evidence = relationship("EvidenceItemModel", back_populates="graph_nodes")


class GraphEdgeModel(Base):
    __tablename__ = "graph_edges"

    edge_id = Column(Integer, primary_key=True, autoincrement=True)
    evidence_id = Column(String(64), ForeignKey("evidence_items.evidence_id", ondelete="CASCADE"), nullable=False)
    source_node = Column(String(128), ForeignKey("graph_nodes.node_id"), nullable=False)
    target_node = Column(String(128), ForeignKey("graph_nodes.node_id"), nullable=False)
    relation_type = Column(String(64), nullable=False)  # CALLS, IMPORTS, CONTAINS, TRIGGERS

    evidence = relationship("EvidenceItemModel", back_populates="graph_edges")


class AuditLogModel(Base):
    __tablename__ = "audit_logs"

    log_id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(String(64), ForeignKey("projects.project_id", ondelete="CASCADE"), nullable=False)
    action = Column(String(128), nullable=False)
    details = Column(Text, nullable=True)
    analyst_name = Column(String(128), nullable=False)
    timestamp = Column(DateTime, default=utc_now, nullable=False)

    project = relationship("ProjectModel", back_populates="audit_logs")
