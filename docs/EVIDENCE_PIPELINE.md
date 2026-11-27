# REVERSEX — Forensic Evidence Pipeline & Chain of Custody

**Document Reference:** RX-EVD-001  
**Standards Compliance:** ISO/IEC 27037 / Federal Rules of Evidence (FRE Rule 902)  
**Storage Model:** Content-Addressed Storage (CAS) with Read-Only Invariants  

---

## 1. Forensic Integrity Principles

ReverseX treats all analyzed binaries and data captures as legal evidence items. Forensic admissibility mandates:
1. **Zero Evidence Modification**: The physical bytes of an ingested sample are never altered, touched in place, or executed directly.
2. **Deterministic Cryptographic Verification**: Every evidence item receives an immutable identity rooted in its SHA-256 and SHA-512 cryptographic digests.
3. **Non-Repudiation Audit Logging**: Any action performed by an investigator (extracting sections, adding comments, applying rules, exporting reports) is recorded in an append-only relational audit trail.

---

## 2. Ingestion & Storage Workflow

```mermaid
sequenceDiagram
    autonumber
    actor Analyst
    participant Gate as Evidence Gateway
    participant CAS as Content-Addressed Store
    participant DB as SQLite Custody Journal
    participant Lab as Working Copy Sandbox

    Analyst->>Gate: Import Binary (sample.exe)
    Gate->>Gate: Compute Hashes (SHA-256, SHA-512, MD5)
    Gate->>CAS: Store Blob in `<project>/evidence/<sha256>.bin`
    Gate->>CAS: Apply OS Read-Only Attributes (NTFS Deny Write)
    Gate->>DB: Insert Record: EV-UUID, Filename, Size, Hashes, Analyst, Timestamp
    
    Analyst->>Lab: Request Patch / Carve Operation
    Lab->>CAS: Read Original Blob
    Lab->>Lab: Instantiate Copy-on-Write Workspace
    Lab->>Analyst: Present Modifiable Clone (Original Remains Intact)
```

---

## 3. Storage Directory Hierarchy

Evidence within a ReverseX project (`.rxproj` directory bundle) is structured as follows:

```text
Project_Case2026/
├── project.db                    # Primary SQLite Database (WAL enabled)
├── project.db-wal
├── evidence/                     # Content-Addressed Evidence Vault (Read-Only)
│   ├── e3b0c44298fc1c14...bin   # Primary sample 1
│   └── 8a6b22c7a01c8901...bin   # Dumped memory module
├── working/                      # Copy-on-Write Analyst Workspaces (Modifiable)
│   ├── patch_working_01.bin
│   └── carved_section_text.bin
├── reports/                      # Cryptographically Signed Investigation Reports
│   └── Report_20261117_1200.html
└── logs/                         # Append-only forensic journal
    └── audit_trail.jsonl
```

---

## 4. Hash Verification & Tamper Detection

At any point during an ongoing investigation, an analyst can trigger **Evidence Verification**:
- The application iterates all registered items in `evidence_items`.
- It streams each physical file off the disk, recomputing SHA-256 and SHA-512 hashes.
- If the recomputed digest differs by even one bit, the workstation issues an immediate **CRITICAL TAMPER ALERT**, flags the evidence record as `COMPROMISED`, and halts further analysis on that item until reviewed.
