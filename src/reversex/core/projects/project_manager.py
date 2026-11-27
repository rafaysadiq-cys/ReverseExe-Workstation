"""
ReverseX Project & Evidence Management Service
Orchestrates project workspaces, SQLite persistence, and forensic chain-of-custody vaulting.
"""

import os
import shutil
import uuid
from datetime import datetime
from typing import Optional, Dict, Any, List

from reversex.core.database.manager import DatabaseManager
from reversex.core.database.models import (
    ProjectModel,
    EvidenceItemModel,
    EvidenceHashModel,
    SectionModel,
    ImportModel,
    ExportModel,
    FindingModel,
    GraphNodeModel,
    GraphEdgeModel,
    AuditLogModel,
)
from reversex.core.file_intelligence.detector import analyze_file_profile
from reversex.formats.pe.parser import PEParser
from reversex.intelligence.behavior_twin.twin import DigitalBehaviorTwin


class ProjectManager:
    def __init__(self):
        self.current_project_dir: Optional[str] = None
        self.db_manager: Optional[DatabaseManager] = None
        self.active_project_id: Optional[str] = None

    def create_project(self, base_dir: str, name: str, case_number: str, analyst_name: str = "Analyst") -> str:
        """
        Creates a new investigation project bundle directory with SQLite database and evidence vault.
        """
        project_folder_name = f"{case_number}_{name.replace(' ', '_')}"
        project_dir = os.path.join(base_dir, project_folder_name)
        os.makedirs(project_dir, exist_ok=True)
        os.makedirs(os.path.join(project_dir, "evidence"), exist_ok=True)
        os.makedirs(os.path.join(project_dir, "working"), exist_ok=True)
        os.makedirs(os.path.join(project_dir, "reports"), exist_ok=True)
        os.makedirs(os.path.join(project_dir, "logs"), exist_ok=True)

        db_path = os.path.join(project_dir, "project.db")
        self.db_manager = DatabaseManager(db_path)
        self.db_manager.initialize_schema()
        self.current_project_dir = project_dir

        project_id = f"RX-PRJ-{uuid.uuid4().hex[:12].upper()}"
        self.active_project_id = project_id

        with self.db_manager.session_scope() as session:
            new_proj = ProjectModel(
                project_id=project_id,
                case_number=case_number,
                name=name,
                analyst_name=analyst_name,
                status="active",
            )
            session.add(new_proj)

            log_entry = AuditLogModel(
                project_id=project_id,
                action="PROJECT_CREATED",
                details=f"Project '{name}' initialized with Case ID {case_number}.",
                analyst_name=analyst_name,
            )
            session.add(log_entry)

        return project_dir

    def open_project(self, project_dir: str) -> Dict[str, Any]:
        """
        Opens an existing project directory and attaches to its SQLite database.
        """
        db_path = os.path.join(project_dir, "project.db")
        if not os.path.exists(db_path):
            raise FileNotFoundError(f"Invalid ReverseX project: project.db missing at {db_path}")

        self.db_manager = DatabaseManager(db_path)
        self.db_manager.initialize_schema()
        self.current_project_dir = project_dir

        with self.db_manager.session_scope() as session:
            proj = session.query(ProjectModel).first()
            if not proj:
                raise ValueError("Corrupt project: No project record in database.")
            self.active_project_id = proj.project_id
            return {
                "project_id": proj.project_id,
                "case_number": proj.case_number,
                "name": proj.name,
                "analyst_name": proj.analyst_name,
                "status": proj.status,
                "created_at": proj.created_at.isoformat(),
            }

    def register_evidence(self, file_path: str) -> Dict[str, Any]:
        """
        Forensically registers a target file into the project's evidence vault.
        Copies the sample into content-addressed storage and marks it read-only.
        """
        if not self.db_manager or not self.current_project_dir or not self.active_project_id:
            raise RuntimeError("No active project loaded.")

        # Ingestion triage
        profile = analyze_file_profile(file_path)
        sha256 = profile["hashes"]["sha256"]

        # Store in evidence vault: <project>/evidence/<sha256>.bin
        vault_filename = f"{sha256}.bin"
        vault_path = os.path.join(self.current_project_dir, "evidence", vault_filename)
        
        if not os.path.exists(vault_path):
            shutil.copy2(file_path, vault_path)
            # Enforce read-only attribute on evidence
            os.chmod(vault_path, 0o444)

        evidence_id = f"EV-{uuid.uuid4().hex[:8].upper()}"

        with self.db_manager.session_scope() as session:
            ev_item = EvidenceItemModel(
                evidence_id=evidence_id,
                project_id=self.active_project_id,
                original_filename=profile["filename"],
                stored_path=vault_path,
                file_size=profile["file_size"],
                detected_format=profile["format"],
                architecture="x86_64" if "64" in profile["format"] else "x86",
                entropy=profile["entropy"],
                is_read_only=True,
            )
            session.add(ev_item)

            # Hashes
            for algo, hval in profile["hashes"].items():
                hash_record = EvidenceHashModel(
                    evidence_id=evidence_id,
                    algorithm=algo.upper(),
                    hash_value=hval,
                )
                session.add(hash_record)

            # Audit log
            log = AuditLogModel(
                project_id=self.active_project_id,
                action="EVIDENCE_REGISTERED",
                details=f"Sample '{profile['filename']}' registered (SHA256: {sha256}).",
                analyst_name="Analyst",
            )
            session.add(log)

        return {
            "evidence_id": evidence_id,
            "vault_path": vault_path,
            "profile": profile,
        }

    def analyze_pe_evidence(self, evidence_id: str, file_path: str) -> Dict[str, Any]:
        """
        Executes deep PE analysis and synthesizes Digital Behavior Twin into the database.
        """
        if not self.db_manager or not self.active_project_id:
            raise RuntimeError("No active project loaded.")

        parser = PEParser(file_path)
        summary = parser.get_summary()
        sections = parser.get_sections()
        imports = parser.get_imports()
        exports = parser.get_exports()

        # Build Digital Behavior Twin
        twin = DigitalBehaviorTwin(os.path.basename(file_path))
        twin_data = twin.build_from_pe(summary, sections, imports)

        with self.db_manager.session_scope() as session:
            # Save sections
            for sec in sections:
                sec_model = SectionModel(
                    evidence_id=evidence_id,
                    name=sec["name"],
                    virtual_address=sec["virtual_address"],
                    virtual_size=sec["virtual_size"],
                    raw_size=sec["raw_size"],
                    raw_offset=sec["raw_offset"],
                    entropy=sec["entropy"],
                    characteristics=0,
                    is_executable=sec["is_executable"],
                    is_writable=sec["is_writable"],
                )
                session.add(sec_model)

            # Save imports
            for imp in imports:
                imp_model = ImportModel(
                    evidence_id=evidence_id,
                    library_name=imp["library"],
                    function_name=imp["function"],
                    ordinal=imp.get("ordinal"),
                    rva=imp.get("rva"),
                    category=imp.get("category"),
                )
                session.add(imp_model)

            # Save exports
            for exp in exports:
                exp_model = ExportModel(
                    evidence_id=evidence_id,
                    function_name=exp["name"],
                    ordinal=exp["ordinal"],
                    rva=exp["rva"],
                )
                session.add(exp_model)

            # Save findings
            for find in twin_data["findings"]:
                find_model = FindingModel(
                    evidence_id=evidence_id,
                    category=find["category"],
                    title=find["title"],
                    description=find["description"],
                    severity=find["severity"],
                    confidence=find["confidence"],
                    mitre_technique=find.get("mitre"),
                )
                session.add(find_model)

            # Save graph nodes & edges
            for node in twin_data["nodes"]:
                node_model = GraphNodeModel(
                    node_id=f"{evidence_id}:{node['id']}",
                    evidence_id=evidence_id,
                    node_type=node["type"],
                    label=node["label"],
                    metadata_json=str(node),
                )
                session.add(node_model)

        return {
            "summary": summary,
            "sections": sections,
            "imports": imports,
            "exports": exports,
            "twin": twin_data,
        }
