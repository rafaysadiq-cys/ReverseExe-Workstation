# REVERSEX — Security Architecture & Defensive Threat Model

**Document Reference:** RX-SEC-001  
**Security Level:** Defensive Workstation / Zero-Trust Malware Analysis  
**Audit Standard:** NIST SP 800-86 / ISO/IEC 27037 (Digital Evidence Handling)  

---

## 1. Core Security Principles

Operating a reverse-engineering workstation requires handling hostile, weaponized, malformed, and adversarial payloads. ReverseX implements a strict zero-trust defensive engineering philosophy:

1. **Untrusted Input Assumption**: Every incoming byte, PE header, resource stream, decompression payload, or imported file is treated as actively malicious until proven otherwise.
2. **Forensic Evidence Immutability**: The analyst's original evidence must never be modified, executed in place, or written to. All analytical transformations (patching, unpacking, carving) occur on isolated working copies.
3. **Execution Separation**: Host execution of unknown executables is architecturally prohibited. Dynamic execution must occur strictly inside disposable, snapshot-revertible hypervisor environments (Hyper-V, Proxmox, or QEMU/KVM).
4. **Air-Gap Privacy Assurance**: By default, no hashes, sample data, network packets, extracted strings, or telemetry are transmitted to third-party endpoints. Online lookups require explicit user confirmation.

---

## 2. Threat Modeling Matrix (STRIDE Analysis)

| Threat Category | Potential Attack Vector | ReverseX Defense & Architectural Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Attacker crafts spoofed digital certificate or metadata in PE file. | Strict WinVerifyTrust verification, root authority check, and explicit UI distinction between self-signed and trusted signatures. |
| **Tampering** | Evidence alteration during investigation or cache corruption. | Cryptographic hashing at ingestion (SHA-256, SHA-512, MD5). Read-only file attributes enforced on the evidence vault. Database integrity checks (`PRAGMA integrity_check`). |
| **Repudiation** | Analyst actions cannot be verified during legal or incident response audits. | Immutable SQLite audit trail logging every view, export, tag, annotation, and rule match with UTC timestamps and analyst ID. |
| **Information Disclosure** | Accidental exfiltration of proprietary or classified sample data to online APIs. | Default offline operation. Network sockets disabled for core analysis. Explicit analyst consent dialog for optional external intelligence queries (e.g. VirusTotal API). |
| **Denial of Service** | Malformed headers (e.g., recursive PE sections, zip bombs, billion laughs XML, infinite loops). | Bounded stream parsers, recursion depth ceilings (max 8 levels for nested archives), memory allocation caps (max 512 MB per parser process), and strict timeouts. |
| **Elevation of Privilege** | Exploit payload embedded in sample targets vulnerability in ReverseX parsers (e.g., buffer overflow in C++/Python). | Memory-safe parsing implementations, execution in sandboxed subprocesses with dropped tokens, no administrative privileges required for static analysis. |

---

## 3. Evidence Protection Architecture

```mermaid
flowchart TD
    RawFile["Incoming Target Sample"] --> IngestGate["Ingestion & Integrity Gateway"]
    IngestGate --> CalcHash["Compute Hashes: SHA-256, SHA-512, MD5"]
    CalcHash --> VaultStore["Evidence Vault (Immutable, Read-Only NTFS ACL)"]
    CalcHash --> DBLog["Log to SQLite Chain-of-Custody"]
    
    VaultStore -. Read-Only Stream .-> WorkerParse["Isolated Parsing Process"]
    WorkerParse --> AnalyzedMeta["Extracted Metadata & Disassembly"]
    AnalyzedMeta --> DBLog
    
    VaultStore -. Read-Only Clone .-> WorkCopy["Copy-on-Write Workspace (Patching/Lab)"]
    WorkCopy --> HexEdit["Analyst Hex Patching / Simulation"]
```

### 3.1 Chain of Custody Enforcement
- **Ingestion Hash**: Immediately upon import, the file is hashed via a streaming buffer.
- **Pre/Post Action Verification**: Any operation that exports or prepares a working copy recalculates hashes against the database baseline.
- **Audit Trails**: Stored in `audit_logs` table with non-rewritable incremental sequence IDs.

---

## 4. Parser Isolation & Memory Safety

To shield the primary GUI workstation process from crafted malicious binaries:
1. **Isolated Subprocess Execution**: Format parsers that handle deeply nested or variable-length data structures run inside separate worker processes.
2. **Resource Throttling**:
   - Maximum Execution Time: 30 seconds per standard file (configurable for large images).
   - Maximum Memory Allowance: 1.0 GB per parsing job.
3. **Abrupt Worker Termination**: If an isolated worker suffers an unhandled exception or access violation, the parent GUI traps the error, flags the sample as `PARSER_FAULT: UNTRUSTED_MALFORMED`, and remains completely stable.

---

## 5. Dynamic Analysis Boundary & Safety Model

Under no circumstances will ReverseX execute user-submitted binaries directly on the host OS.
When dynamic analysis is invoked:
1. The sample hash and payload are staged to an isolated Hyper-V / external sandbox bridge.
2. The VM is booted from a clean baseline snapshot.
3. Guest agents monitor process creation, module loads, filesystem mutations, and registry writes.
4. Telemetry is streamed back across a virtual serial port or dedicated host-only internal interface.
5. The VM is discarded and restored to clean snapshot state.
