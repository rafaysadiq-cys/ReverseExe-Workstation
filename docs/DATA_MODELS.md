# REVERSEX — Database & Relational Data Models

**Document Reference:** RX-DB-001  
**Database Engine:** SQLite 3 (WAL Mode Enabled)  
**ORM / Data Access:** SQLAlchemy / Native Python DB-API  
**Integrity Guarantee:** Foreign Keys Enforced, Atomic Transactions  

---

## 1. Schema Overview

ReverseX stores project metadata, registered evidence, binary extractions, disassembly routines, and behavior twin models in normalized relational tables.

```mermaid
erDiagram
    PROJECTS ||--o{ EVIDENCE_ITEMS : contains
    EVIDENCE_ITEMS ||--o{ EVIDENCE_HASHES : has
    EVIDENCE_ITEMS ||--o{ BINARIES : analyzes
    EVIDENCE_ITEMS ||--o{ EVIDENCE_EVENTS : logs
    BINARIES ||--o{ SECTIONS : divides
    BINARIES ||--o{ IMPORTS : declares
    BINARIES ||--o{ EXPORTS : exposes
    BINARIES ||--o{ FUNCTIONS : contains
    FUNCTIONS ||--o{ BASIC_BLOCKS : structures
    EVIDENCE_ITEMS ||--o{ FINDINGS : produces
    FINDINGS ||--o{ GRAPH_NODES : maps_to
    GRAPH_NODES ||--o{ GRAPH_EDGES : connects
```

---

## 2. Table Specifications

### 2.1 projects
```sql
CREATE TABLE projects (
    project_id TEXT PRIMARY KEY,          -- Format: RX-PRJ-UUID
    case_number TEXT NOT NULL,           -- Analyst case ID e.g. CASE-2026-001
    name TEXT NOT NULL,
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    analyst_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' -- active, archived, closed
);
```

### 2.2 evidence_items
```sql
CREATE TABLE evidence_items (
    evidence_id TEXT PRIMARY KEY,        -- Format: EV-UUID
    project_id TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    detected_format TEXT NOT NULL,       -- PE32, PE32+, ELF64, MACHO, etc.
    architecture TEXT NOT NULL,          -- x86, x64, ARM, etc.
    entropy REAL NOT NULL,
    is_read_only INTEGER DEFAULT 1,
    acquisition_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id) REFERENCES projects(project_id) ON DELETE CASCADE
);
```

### 2.3 evidence_hashes
```sql
CREATE TABLE evidence_hashes (
    hash_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,             -- SHA256, SHA512, MD5, SSDEEP
    hash_value TEXT NOT NULL,
    computed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE
);
```

### 2.4 sections
```sql
CREATE TABLE sections (
    section_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    name TEXT NOT NULL,                  -- e.g. .text, .rdata, .data
    virtual_address INTEGER NOT NULL,
    virtual_size INTEGER NOT NULL,
    raw_size INTEGER NOT NULL,
    raw_offset INTEGER NOT NULL,
    entropy REAL NOT NULL,
    characteristics INTEGER NOT NULL,
    is_executable INTEGER DEFAULT 0,
    is_writable INTEGER DEFAULT 0,
    FOREIGN KEY(evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE
);
```

### 2.5 imports & exports
```sql
CREATE TABLE imports (
    import_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    library_name TEXT NOT NULL,          -- e.g. KERNEL32.dll
    function_name TEXT NOT NULL,         -- e.g. CreateProcessW
    ordinal INTEGER,
    hint INTEGER,
    rva INTEGER,
    category TEXT,                       -- Process, Filesystem, Network, Memory
    FOREIGN KEY(evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE
);

CREATE TABLE exports (
    export_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    function_name TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    rva INTEGER NOT NULL,
    FOREIGN KEY(evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE
);
```

### 2.6 functions & disassembly
```sql
CREATE TABLE functions (
    function_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    start_rva INTEGER NOT NULL,
    end_rva INTEGER NOT NULL,
    name TEXT NOT NULL,                  -- sub_401000 or identified symbol
    is_exported INTEGER DEFAULT 0,
    is_entry_point INTEGER DEFAULT 0,
    basic_block_count INTEGER DEFAULT 1,
    cyclomatic_complexity INTEGER DEFAULT 1,
    FOREIGN KEY(evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE
);

CREATE TABLE basic_blocks (
    block_id INTEGER PRIMARY KEY AUTOINCREMENT,
    function_id INTEGER NOT NULL,
    start_rva INTEGER NOT NULL,
    end_rva INTEGER NOT NULL,
    instruction_count INTEGER NOT NULL,
    FOREIGN KEY(function_id) REFERENCES functions(function_id) ON DELETE CASCADE
);
```

### 2.7 findings & digital twin
```sql
CREATE TABLE findings (
    finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    category TEXT NOT NULL,              -- SuspiciousAPI, HighEntropy, Packer, MITRE
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,              -- Informational, Low, Medium, High, Critical
    confidence TEXT NOT NULL,            -- Confirmed, Strong, Suspected
    mitre_technique TEXT,                -- e.g. T1055
    offset_ref INTEGER,
    FOREIGN KEY(evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE
);

CREATE TABLE graph_nodes (
    node_id TEXT PRIMARY KEY,
    evidence_id TEXT NOT NULL,
    node_type TEXT NOT NULL,             -- Section, Import, Function, Event, Finding
    label TEXT NOT NULL,
    metadata_json TEXT,
    FOREIGN KEY(evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE
);

CREATE TABLE graph_edges (
    edge_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    source_node TEXT NOT NULL,
    target_node TEXT NOT NULL,
    relation_type TEXT NOT NULL,         -- CALLS, IMPORTS, MODIFIES, CONTAINS
    FOREIGN KEY(evidence_id) REFERENCES evidence_items(evidence_id) ON DELETE CASCADE,
    FOREIGN KEY(source_node) REFERENCES graph_nodes(node_id),
    FOREIGN KEY(target_node) REFERENCES graph_nodes(node_id)
);
```

---

## 3. SQLite Pragmas & Optimizations

On database initialization, ReverseX executes:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -64000; -- 64MB Cache
```
This guarantees maximum read/write concurrency during high-throughput analysis passes without blocking the UI reader threads.
