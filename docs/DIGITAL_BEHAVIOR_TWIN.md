# REVERSEX — Signature Innovation 01: Digital Behavior Twin

**Document Reference:** RX-INV-001  
**Concept:** Evidence-Linked Semantic Graph Model of Software Behavior  
**Theoretical Basis:** Program Dependence Graphs (PDG) + Provenance Attributed Graphs (PAG)  

---

## 1. Architectural Concept

A **Digital Behavior Twin** in ReverseX is a structured, evidence-grounded approximation of an application's internal structure and operational capabilities. Rather than viewing an executable as disconnected fragments (a raw hex dump, a list of strings, a separate list of imports), the Digital Behavior Twin synthesizes these disparate observations into a unified, directed knowledge graph.

Every vertex (node) in the twin represents an entity (Section, Function, Import, Runtime Event, Finding, Memory Artifact). Every edge represents an evidence-supported relationship (Calls, Allocates, Writes, Injects, Transmits).

```mermaid
graph LR
    Sec[Section: .text] -->|Contains| Fn[Function: sub_00401500]
    Fn -->|Invokes| Imp1[Import: VirtualAllocEx]
    Fn -->|Invokes| Imp2[Import: WriteProcessMemory]
    Fn -->|Invokes| Imp3[Import: CreateRemoteThread]
    
    Imp1 & Imp2 & Imp3 -->|Synthesizes Pattern| Find[Finding: Process Injection (T1055)]
    
    Find -->|Observed At Runtime| Evt[Runtime Event: PID 4120 Memory Injected]
    Evt -->|Dumps Memory| Mem[Memory Region: RWX 0x02AB0000]
```

---

## 2. Graph Node & Edge Taxonomy

### 2.1 Node Types
1. **Structural Nodes**:
   - `NODE_SECTION`: PE/ELF sections (`.text`, `.data`, `.rsrc`).
   - `NODE_FUNCTION`: Disassembled routine identified by entry point RVA.
   - `NODE_BASIC_BLOCK`: Elementary sequence of instructions with single entry/exit.
2. **Interface Nodes**:
   - `NODE_IMPORT`: External API declaration (e.g. `ws2_32.dll!connect`).
   - `NODE_EXPORT`: Exported symbol or COM interface.
3. **Artifact Nodes**:
   - `NODE_STRING`: Extracted indicator string (IP address, URL, registry path, mutex).
   - `NODE_RESOURCE`: Embedded configuration, bitmap, or child payload.
4. **Behavioral Nodes**:
   - `NODE_RUNTIME_EVENT`: Observed execution telemetry (Process spawn, Registry write, Socket connect).
   - `NODE_FINDING`: Security classification or MITRE ATT&CK technique mapping.

### 2.2 Edge Relations
- `CONTAINS(ParentNode, ChildNode)`
- `REFERENCES(SourceInstruction, TargetAddress)`
- `CALLS(CallerFunction, TargetAPI)`
- `TRIGGERS(API, RuntimeEvent)`
- `CORRELATES_TO(StaticFinding, RuntimeObservation)`

---

## 3. Behavior Synthesis Algorithm

The Digital Behavior Twin Engine constructs the twin in real-time through the following algorithm:

1. **Static Ingestion**:
   - Parse PE headers, sections, and import directory.
   - Add nodes for all sections and imported DLLs/APIs.
2. **Code Flow Analysis**:
   - Disassemble the entry point and exported functions.
   - For every `call [iat_offset]` or `call immediate`, construct a `CALLS` edge connecting the caller function to the corresponding imported API node.
3. **Behavioral Categorization**:
   - Map APIs to behavioral buckets:
     - `Process Control`: `CreateProcess`, `OpenProcess`, `TerminateProcess`.
     - `Memory Manipulation`: `VirtualAlloc`, `VirtualProtect`, `WriteProcessMemory`.
     - `Filesystem`: `CreateFile`, `WriteFile`, `DeleteFile`.
     - `Registry`: `RegSetValueEx`, `RegCreateKeyEx`.
     - `Networking`: `WSAStartup`, `socket`, `connect`, `InternetOpenUrl`.
     - `Evasion / Anti-Debug`: `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`.
4. **Behavioral Inference**:
   - If a function contains calls matching a known behavioral chain (e.g. `VirtualAllocEx` -> `WriteProcessMemory` -> `CreateRemoteThread`), create an inferred `FINDING` node linked to each participating call site with exact RVA references.

---

## 4. Analyst Interaction in ReverseX

In the ReverseX workspace, clicking on any element in the **Digital Behavior Twin** pane instantly synchronizes the workstation:
- Clicking a function node centers the Disassembly view at its start address.
- Clicking an imported API highlights all disassembler call instructions referencing it.
- Clicking a finding filters the timeline to the exact milliseconds when associated events occurred.
