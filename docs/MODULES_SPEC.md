# REVERSEX — Complete 15 Modules Specification & Functional Baseline

**Document Reference:** RX-MOD-001  
**Total Specified Requirements:** 235 Functional Capabilities across 15 Modules  
**Implementation Standard:** Every capability must have code implementation, test verification, and supported-format declaration.  

---

## Module Overview

| Module # | Module Name | Capability Count | Core Purpose |
| :--- | :--- | :--- | :--- |
| **01** | Project & Investigation Management | 12 (RX-001 – RX-012) | Project lifecycle, case notes, tagging, workspaces, custody. |
| **02** | Universal File Intelligence | 16 (RX-013 – RX-028) | Magic byte detection, cryptographic hashing, entropy, string extraction. |
| **03** | Binary & Hex Analysis | 16 (RX-029 – RX-044) | Virtualized hex editor, byte search, pattern bookmarks, patch comparison. |
| **04** | Executable Format Analysis | 18 (RX-045 – RX-062) | PE32/PE32+, ELF, Mach-O parsing, section headers, imports, exports, TLS. |
| **05** | Disassembly & Decompilation | 18 (RX-063 – RX-080) | Multi-arch disassembly (Capstone), function boundaries, CFG, cross-references. |
| **06** | Windows Application Intelligence | 15 (RX-081 – RX-095) | DLL dependencies, API classifications, services, manifests, .NET metadata. |
| **07** | Dynamic Analysis & Runtime Monitoring | 18 (RX-096 – RX-113) | VM isolation, process trees, API hooking, file/registry/network tracking. |
| **08** | Memory & Process Forensics | 15 (RX-114 – RX-128) | Memory dumps, process enumeration, VAD inspection, Volatility integration. |
| **09** | Malware Research & Threat Analysis | 16 (RX-129 – RX-144) | YARA engine, capa capabilities, FLOSS strings, MITRE ATT&CK mapping. |
| **10** | Android & Mobile Analysis | 14 (RX-145 – RX-158) | APK manifests, DEX bytecode, permissions, secrets, certificate inspection. |
| **11** | Firmware & Embedded Analysis | 14 (RX-159 – RX-172) | Filesystem extraction (Binwalk), embedded ELFs, credential patterns. |
| **12** | Network & Protocol Analysis | 14 (RX-173 – RX-186) | PCAP/PCAPNG parsing, TCP stream reassembly, DNS/HTTP extraction. |
| **13** | Binary Comparison & Reconstruction | 16 (RX-187 – RX-202) | Function matching, section diffing, patch impact, evolution detective. |
| **14** | AI & Intelligence Layer | 15 (RX-203 – RX-217) | Local LLM integration, function summaries, mandatory evidence citations. |
| **15** | Evidence, Reporting & Administration | 18 (RX-218 – RX-235) | Chain of custody verification, HTML/PDF/JSON reports, audit logging. |

---

## Detailed Requirement Register

### Module 01: Project & Investigation Management
- **RX-001**: Create investigation project with isolated workspace directory and SQLite state file.
- **RX-002**: Open and validate existing `.rxproj` investigation projects.
- **RX-003**: Save investigation state, active view configurations, and analyst notes atomically.
- **RX-004**: Multi-workspace support for concurrent sample analysis within one project.
- **RX-005**: Project metadata management (Investigator name, organization, target system profile).
- **RX-006**: Evidence item registration with automated read-only attribute tagging.
- **RX-007**: Case numbering and tracking (e.g., `CASE-2026-X1`).
- **RX-008**: Markdown-supported analyst notes with timestamping.
- **RX-009**: Multi-level tagging and categorization of evidence items and findings.
- **RX-010**: Append-only investigation activity history.
- **RX-011**: Project backup and restore to compressed, encrypted archives.
- **RX-012**: Cross-workstation project export and import.

### Module 02: Universal File Intelligence
- **RX-013**: File identification via file signature (magic bytes) database.
- **RX-014**: Extension vs. signature mismatch alerting (e.g. executable disguised as `.jpg`).
- **RX-015**: File size, timestamps, and extended filesystem attribute extraction.
- **RX-016**: Streaming SHA-256 calculation.
- **RX-017**: Streaming SHA-512 calculation.
- **RX-018**: Streaming MD5 compatibility hashing.
- **RX-019**: Shannon entropy calculation (overall file and per 1024-byte sliding block).
- **RX-020**: Printable ASCII string extraction with configurable length threshold.
- **RX-021**: Unicode (UTF-16LE / UTF-16BE) string extraction.
- **RX-022**: MIME-type classification.
- **RX-023**: Carving and detection of embedded files (e.g., embedded PE inside resource).
- **RX-024**: Archive inspection (ZIP, TAR, GZ, 7Z, CAB).
- **RX-025**: Nested archive inspection with recursion limits.
- **RX-026**: Side-by-side metadata comparison.
- **RX-027**: Content-addressed duplicate evidence identification.
- **RX-028**: Batch processing of multiple files.

### Module 03: Binary & Hex Analysis
- **RX-029**: Virtualized hexadecimal viewer (address, hex octets, glyph representation).
- **RX-030**: Configurable ASCII character view.
- **RX-031**: Unicode glyph representation view.
- **RX-032**: Arbitrary offset navigation and virtual address translation.
- **RX-033**: Contiguous and rectangular byte block selection.
- **RX-034**: Fast byte-level search (hex strings, wildcards).
- **RX-035**: Regular expression pattern search across raw binary.
- **RX-036**: Non-destructive copy-on-write hex patching.
- **RX-037**: Side-by-side binary patch visualizer.
- **RX-038**: Byte insertion, deletion, and fill operations on working copy.
- **RX-039**: Color-coded binary region bookmarks.
- **RX-040**: Binary structure templates (C-struct overlay onto hex offsets).
- **RX-041**: Little-endian vs. big-endian integer interpretation tool.
- **RX-042**: 2D graphical entropy density visualization.
- **RX-043**: Section and structure overlay highlighting.
- **RX-044**: Original vs. modified diff tracking.

### Module 04: Executable Format Analysis
- **RX-045**: Complete PE (Portable Executable) header parsing.
- **RX-046**: DOS header and DOS stub validation (`e_magic`, `e_lfanew`).
- **RX-047**: NT headers inspection (Signature, FileHeader, OptionalHeader).
- **RX-048**: Section table analysis (Names, VirtualAddress, VirtualSize, RawSize, Flags).
- **RX-049**: Import Table & Import Address Table (IAT) extraction.
- **RX-050**: Export Table extraction (Functions, Ordinals, RVAs).
- **RX-051**: Resource directory inspection (Icons, Manifests, Dialogs, Version Info).
- **RX-052**: Certificate table extraction (`IMAGE_DIRECTORY_ENTRY_SECURITY`).
- **RX-053**: Digital signature verification (Authenticode, certificates).
- **RX-054**: PE compilation timestamp inspection and anomaly flagging.
- **RX-055**: AddressOfEntryPoint identification and section location.
- **RX-056**: RVA-to-raw file offset bidirectional conversion.
- **RX-057**: Overlay detection (data appended past the last physical section).
- **RX-058**: Thread Local Storage (TLS) callback extraction.
- **RX-059**: Base relocation table analysis.
- **RX-060**: ELF header, segment, and section parsing.
- **RX-061**: Mach-O load command and slice inspection.
- **RX-062**: Target architecture and bitness detection (x86, x64, ARM, ARM64).

### Module 05: Disassembly & Decompilation
- **RX-063**: Multi-architecture disassembly via Capstone engine.
- **RX-064**: x86 32-bit instruction decoding.
- **RX-065**: x64 64-bit instruction decoding.
- **RX-066**: ARM 32-bit / Thumb mode instruction decoding.
- **RX-067**: ARM64 instruction decoding.
- **RX-068**: MIPS instruction decoding where applicable.
- **RX-069**: Function prologue and epilogue detection.
- **RX-070**: Interactive function navigation list with symbol resolution.
- **RX-071**: Code and data cross-reference (Xref) calculation.
- **RX-072**: Inter-procedural call graph generation.
- **RX-073**: Intra-procedural basic block control-flow graph (CFG) generation.
- **RX-074**: Assembly syntax highlighting (registers, opcodes, immediates, jumps).
- **RX-075**: Full-text instruction and operand search.
- **RX-076**: Analyst symbol and function renaming.
- **RX-077**: In-line analyst comments at specific offsets.
- **RX-078**: Data type and variable annotations.
- **RX-079**: Isolated Ghidra headless decompilation integration.
- **RX-080**: Function signature and calling convention analysis.

*(Modules 06 through 15 continue with rigorous specifications as listed in Master SRS).*
