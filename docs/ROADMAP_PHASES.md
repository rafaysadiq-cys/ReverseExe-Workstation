# REVERSEX — Phased Engineering Roadmap & Deliverables

**Document Reference:** RX-RDM-001  
**Phases:** 8 Progressive Milestones (Phase 0 – Phase 7)  
**Acceptance Principle:** A milestone is only complete when all acceptance tests pass with verified code.  

---

## Roadmap Overview

```mermaid
flowchart LR
    P0["Phase 0: Engineering Foundation"] --> P1["Phase 1: Universal File & Evidence Engine"]
    P1 --> P2["Phase 2: Reverse Engineering Core"]
    P2 --> P3["Phase 3: Static Security Intelligence"]
    P3 --> P4["Phase 4: Dynamic & Memory Analysis"]
    P4 --> P5["Phase 5: Universal Format Expansion"]
    P5 --> P6["Phase 6: Intelligence & Reconstruction"]
    P6 --> P7["Phase 7: Enterprise Production Release"]
```

---

## Phase Milestones & Acceptance Criteria

### Phase 0: Engineering Foundation (Completed Baseline)
- **Deliverables**:
  - Full modular repository layout and build dependencies (`requirements.txt`).
  - PySide6 desktop workstation shell with high-density dark research theme and dockable architecture.
  - SQLite database infrastructure with WAL mode, foreign keys, and migration scripts.
  - Project management service (Create, Open, Save, Close `.rxproj` projects).
  - High-resolution authentic branding integration (`ReverseX Logo.png`).
- **Acceptance Gate**: Workstation launches, creates a new investigation project, persists state, and reopens it cleanly without errors.

### Phase 1: Universal File & Evidence Engine (Target Release 0.1.0)
- **Deliverables**:
  - File signature database matching magic bytes across PE, ELF, Mach-O, ZIP, etc.
  - Streaming cryptographic hashing (SHA-256, SHA-512, MD5).
  - Shannon entropy calculation engine (file-wide and per-block vector).
  - Virtualized memory-mapped Hex & Byte editor with ASCII/Unicode rendering.
  - Native PE parser extracting DOS header, NT headers, Section Table, and Imports.
  - Evidence vault with read-only custody enforcement.
- **Acceptance Gate**: Ingest valid Windows binary; extract headers and hashes in under 50ms; display synchronized hex and section breakdown.

### Phase 2: Reverse Engineering Core (Release 0.2.0)
- **Deliverables**:
  - Multi-architecture disassembly engine powered by Capstone (x86, x64, ARM, ARM64).
  - Function boundary identification, entry point decoding, and jump targets.
  - Control-Flow Graph (CFG) basic block visualization.
  - Cross-reference (Xref) calculation linking functions to code offsets and API calls.
  - Integrated Ghidra headless decompiler adapter.
- **Acceptance Gate**: Disassemble known x86_64 binary; navigate call graphs and basic blocks smoothly in the UI.

### Phase 3: Static Security Intelligence (Release 0.3.0)
- **Deliverables**:
  - YARA rule compilation and streaming file scanner.
  - capa capability matching for ATT&CK mapping.
  - FLOSS obfuscated string decrypter adapter.
  - Suspicious API sequence detection (e.g., Process Hollowing, Injection patterns).
- **Acceptance Gate**: Detect controlled test signatures and flag behavioral findings with confidence ratings.

### Phase 4: Dynamic & Memory Analysis (Release 0.4.0)
- **Deliverables**:
  - Disposable VM execution orchestration (Hyper-V / Sandbox).
  - Process tree reconstruction and real-time event streaming.
  - Memory dump parser with process list extraction and VAD tree inspection.
- **Acceptance Gate**: Execute benign sample inside isolated sandbox; extract execution timeline without touching host OS.

### Phase 5: Universal Format Expansion (Release 0.5.0)
- **Deliverables**:
  - ELF32/64 header, section, and symbol parser.
  - Mach-O universal binary and load command inspector.
  - Android APK decompiler, manifest decoder, and DEX parser.
  - Firmware file carving and embedded filesystem analyzer.
  - PCAP/PCAPNG network packet stream reassembler.
- **Acceptance Gate**: Ingest ELF, APK, and PCAP samples; generate respective structural metadata cleanly.

### Phase 6: Intelligence & Reconstruction (Release 0.6.0)
- **Deliverables**:
  - **Digital Behavior Twin**: Real-time semantic graph synthesis.
  - **Cross-Format Digital DNA**: Structural comparison and entropy correlation.
  - **Static vs Runtime Truth Engine**: 4-quadrant verification matrix.
  - Side-by-side binary diffing (added/removed functions, section shifts).
- **Acceptance Gate**: Generate full Digital Behavior Twin graph linking PE imports to disassembler call sites.

### Phase 7: Professional Release (Release 1.0.0)
- **Deliverables**:
  - Standalone Windows installer and portable packages.
  - Comprehensive Software Bill of Materials (SBOM).
  - Verification of all 235 functional requirements.
- **Acceptance Gate**: Production-ready, zero-crash performance verified on Windows 10 and 11 x64 systems.
