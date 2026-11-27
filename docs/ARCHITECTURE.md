# REVERSEX — System Architecture & Pipeline Design

**Architecture Version:** 1.0  
**Pattern:** Modular Hybrid Layered Architecture with Isolated Worker IPC  
**Concurrency Model:** Event-Driven Asynchronous Pipeline + Native Threadpool  

---

## 1. Architectural Layers

```mermaid
graph TD
    subgraph L1["Layer 1: Presentation (PySide6 / Qt6)"]
        UI_Dash["Investigation Dashboard"]
        UI_Hex["Virtual Hex & Byte Editor"]
        UI_Code["Disassembly & CFG Workspace"]
        UI_Twin["Digital Behavior Twin View"]
        UI_Dock["Dockable DockManager & Tabs"]
    end

    subgraph L2["Layer 2: Application Services"]
        App_Proj["Project & Session Manager"]
        App_Jobs["Job Orchestrator (Priority Queue)"]
        App_Evid["Evidence & Provenance Service"]
        App_Rep["Report Compilation Engine"]
    end

    subgraph L3["Layer 3: ReverseX Core & Native Engines"]
        Core_Id["Universal File Intelligence"]
        Core_PE["PE32/PE32+ Deep Engine"]
        Core_Disasm["Multi-Arch Disassembler (Capstone)"]
        Core_Corr["Cross-Format Correlation"]
        Core_Twin["Behavior Twin Synthesis"]
        Core_Truth["Static vs Runtime Truth Engine"]
    end

    subgraph L4["Layer 4: Data, Storage & Isolation"]
        DB_SQL["SQLite Database (WAL Mode)"]
        Store_CAS["Content-Addressed Evidence Store"]
        Sandbox_VM["Disposable VM / Sandbox Boundary"]
    end

    L1 --> L2
    L2 --> L3
    L3 --> L4
```

---

## 2. Layer Definitions & Component Breakdown

### 2.1 Layer 1: Presentation Layer
- **Technology**: PySide6 (Qt 6.8+).
- **Design Philosophy**: Industrial research workstation. Clean, dark charcoal/graphite styling, monospace hex editors, hardware-accelerated control-flow rendering, zero AI clutter or marketing embellishments.
- **Key Modules**:
  - `MainWindow`: Orchestrates dockable panels (Hex View, Symbol Explorer, Disassembly, Imported APIs, Behavior Graph, Activity Log).
  - `HexWidget`: Virtualized byte viewer supporting multi-gigabyte files via memory-mapped buffers.
  - `DisasmWidget`: Visualizes basic blocks, addresses, opcodes, operands, and interactive jump targets.
  - `GraphWidget`: Renders function call graphs and entity relationships using Qt GraphicsView or NetworkX graph layouts.

### 2.2 Layer 2: Application Services Layer
- **Job Orchestrator**: Manages background analysis threads (`QThreadPool`, `multiprocessing`) to guarantee 60 FPS UI responsiveness.
- **Evidence Service**: Handles file registration, calculates baseline cryptographic digests, tracks analyst operations, and enforces read-only access.
- **Project Manager**: Serializes investigation state to SQLite databases (`.rxproj` packages).

### 2.3 Layer 3: ReverseX Core
- **Native Binary Parsers**: In-process parsers written for maximum throughput (zero allocation where possible). Parses headers, sections, exports, imports, resources, debug tables, security directories, and relocations.
- **Capstone Disassembly Engine**: Converts raw code sections into structured instructions, basic blocks, and operand cross-references.
- **Digital Behavior Twin Core**: Aggregates static characteristics, library dependencies, API behavioral categories, and runtime observations into a unified directed graph.

### 2.4 Layer 4: Storage & Isolation Boundary
- **SQLite Database**: ACID-compliant transactional persistence using SQLite with `PRAGMA journal_mode=WAL` and foreign key enforcement.
- **Content-Addressed Storage (CAS)**: Evidence blobs are indexed by their SHA-256 hash.
- **Worker Isolation**: Untrusted dynamic execution and third-party integrations (e.g. Ghidra, Volatility, Frida) communicate via isolated subprocesses with restricted IPC.

---

## 3. High-Performance Processing Pipeline

```mermaid
sequenceDiagram
    autonumber
    actor Analyst
    participant UI as PySide6 Workspace
    participant Orch as Job Orchestrator
    participant Intel as File Intelligence
    participant Parser as PE/ELF Engine
    participant Disasm as Disassembly Engine
    participant Twin as Behavior Twin
    participant DB as SQLite Storage

    Analyst->>UI: Ingest Target File (Drag & Drop)
    UI->>Orch: Submit Ingestion Job
    Orch->>Intel: Register Evidence & Compute Hashes (SHA-256, SHA-512, MD5)
    Intel->>DB: Store Evidence Record (Read-Only)
    Intel-->>UI: File Profile (Format, Magic, Entropy)
    
    Orch->>Parser: Parse Headers, Sections & Import Table
    Parser->>DB: Store Sections, Imports, Exports
    Parser-->>UI: Update Sections & Symbol Tree
    
    Orch->>Disasm: Disassemble Entry Point / Text Section
    Disasm->>DB: Store Basic Blocks & Functions
    Disasm-->>UI: Populate Disassembly & CFG
    
    Orch->>Twin: Correlate APIs, Strings & Code Blocks
    Twin->>DB: Synthesize Digital Behavior Twin
    Twin-->>UI: Display Behavior Twin Graph
```

---

## 4. Concurrency & Performance Guarantees

1. **Non-Blocking GUI**: All file I/O, hashing, parsing, and disassembly execute strictly off the Qt UI thread.
2. **Memory Mapped File I/O (`mmap`)**: Raw byte navigation across multi-hundred megabyte samples does not load the entire payload into heap memory.
3. **Structured Worker IPC**: Parsing failures or corrupt binaries terminate within isolated workers without crashing the parent workstation.
