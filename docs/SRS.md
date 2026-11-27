# REVERSEX — Master Software Requirements Specification (SRS)

**Document Reference:** RX-SRS-001  
**Target Platform:** Windows 10 / 11 x64  
**Classification:** Research-Grade Defensive Reverse Engineering & Forensic Workstation  
**Operating Mode:** Offline-First (Optional Isolated External Intelligence)  

---

## 1. Executive Summary & Vision

ReverseX is an integrated, industrial-grade reverse engineering and digital forensic intelligence workstation engineered to dissect, correlate, and reconstruct the behavior of software, compiled binaries, operating system artifacts, firmware images, memory dumps, and network streams.

Unlike conventional graphical front-ends that merely invoke external command-line tools, ReverseX provides:
1. **Native High-Performance Analysis**: In-process memory-mapped parsers for PE/COFF, ELF, and binary structures yielding sub-millisecond inspection times.
2. **Unified Forensic Evidence Core**: Relational investigation database tracking provenance, cryptographic hashes, and chain of custody.
3. **Digital Behavior Twin**: An evidence-linked semantic model mapping binary sections, imported APIs, disassemblies, execution flow, process interactions, and observed indicators.
4. **Static vs. Runtime Truth Engine**: Rigorous distinction between compiled dormant capabilities and observed runtime executions.
5. **Zero-Trust Defensive Design**: Strict isolation of untrusted target samples, preventing accidental host compromise or malformed parser crashes.

---

## 2. Product Objectives

| Identifier | Objective Description |
| :--- | :--- |
| **OBJ-01** | Support multi-format binary and artifact ingestion (PE, ELF, Mach-O, DEX/APK, Firmware, Memory, Network). |
| **OBJ-02** | Provide synchronized static and dynamic analysis workflows without freezing the analyst workstation. |
| **OBJ-03** | Integrate multi-architecture disassembly (x86, x64, ARM, ARM64) and decompilation backends. |
| **OBJ-04** | Rapidly detect anomalous sections, packed binaries, obfuscation patterns, and threat indicators. |
| **OBJ-05** | Synthesize static imports, control flow graphs, and recorded runtime events into unified relationship graphs. |
| **OBJ-06** | Conduct function-level, section-level, and byte-level binary diffing across software revisions. |
| **OBJ-07** | Map comprehensive dependency hierarchies and inter-module load orders. |
| **OBJ-08** | Enforce forensic non-repudiation and cryptographic evidence immutability (SHA-256, SHA-512, MD5). |
| **OBJ-09** | Function seamlessly in air-gapped / offline environments with zero unauthorized telemetry. |
| **OBJ-10** | Generate verified, reproducible investigation reports in HTML, JSON, and PDF formats. |
| **OBJ-11** | Deliver a sandboxed, capability-permissioned plugin SDK. |
| **OBJ-12** | Support strictly optional, localized or gated AI explanation with mandatory evidence citations. |

---

## 3. Scope Boundaries

### In Scope
- Deep static analysis of Windows PE32/PE32+ (EXE, DLL, SYS, OCX) and .NET assemblies.
- Disassembly, basic block recovery, and control-flow graph (CFG) generation.
- Universal hex inspection, binary patching on working copies, and structural templates.
- Forensic import/export extraction, digital signature validation, and entropy mapping.
- Relational investigation project persistence using SQLite WAL.
- Isolated process execution tracking within virtualized disposable environments.
- YARA rule matching, capability mapping, and IOC extraction.

### Explicitly Out of Scope
- Automated exploitation of discovered binary vulnerabilities.
- Bypassing commercial anti-piracy, DRM, or software licensing controls.
- Running untrusted malware directly on the host operating system.
- Treating unverified machine-learning or LLM inferences as verified forensic findings.
- Claiming 100% loss-free original source-code reconstruction from arbitrary stripped binaries.

---

## 4. Supported Formats & Capability Matrix

| Category | Extensions | Primary Analytical Operations |
| :--- | :--- | :--- |
| **Windows Executables** | `.exe`, `.dll`, `.sys`, `.ocx` | PE parsing, DOS/NT headers, sections, imports, exports, resources, relocations, TLS, disassembly, entropy. |
| **Windows Packages** | `.msi`, `.msix`, `.appx` | Archive structure, manifest analysis, embedded binary extraction, digital signatures. |
| **.NET Binaries** | `.exe`, `.dll` | CLR header inspection, metadata streams, manifest module definitions, IL disassembly. |
| **Linux Executables** | `.elf`, `.so`, `.o` | ELF32/64 header parsing, program headers, section headers, dynamic symbols, PLT/GOT analysis. |
| **Apple Binaries** | `.dylib`, `.macho` | Mach-O load commands, segments, symbols, Fat/Universal binary parsing. |
| **Android Packages** | `.apk`, `.dex`, `.aab` | AndroidManifest XML decoding, DEX bytecode parsing, permission matrix, exported components. |
| **Firmware Images** | `.bin`, `.img`, `.fw` | Magic byte carving, entropy discontinuity detection, embedded filesystem identification. |
| **Memory Dumps** | `.dmp`, `.raw` | Process table enumeration, module listings, memory string scanning, VAD tree inspection. |
| **Network Captures** | `.pcap`, `.pcapng` | Frame parsing, IP/TCP flow reconstruction, DNS query analysis, HTTP session extraction. |

---

## 5. System Standards & Operational Constraints

1. **Deterministic Execution**: Parsing the same binary file multiple times must yield identical structured models and hashes.
2. **Sub-Millisecond UI Latency**: Hex scrolling, instruction navigation, and search queries across 100,000+ items must execute via background indexing and virtualized views.
3. **Evidence Immutability**: The application will refuse write access to registered primary evidence files, creating copy-on-write clones for patching or carving.
