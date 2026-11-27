# REVERSEX — Static Binary Analysis & Structural Parsing Engine

**Document Reference:** RX-STA-001  
**Scope:** PE32/PE32+, ELF, Mach-O, .NET CLR, Bytecode Inspection  
**Performance Profile:** Zero-Allocation Header Parsing, In-Memory Structural Offsets  

---

## 1. Portable Executable (PE) Deep Engine

The ReverseX PE deep engine inspects every layer of the Windows executable format:

### 1.1 DOS & NT Headers
- **DOS Header**: Validates `IMAGE_DOS_SIGNATURE` (`0x5A4D`, "MZ") and extracts `e_lfanew` pointer to the NT headers.
- **PE Signature**: Validates `IMAGE_NT_SIGNATURE` (`0x00004550`, "PE\0\0").
- **File Header**: Analyzes `Machine` (e.g. `IMAGE_FILE_MACHINE_I386` vs `IMAGE_FILE_MACHINE_AMD64`), `NumberOfSections`, `TimeDateStamp`, `Characteristics` (DLL, Executable, System driver).
- **Optional Header**: Inspects `Magic` (`0x10b` for PE32, `0x20b` for PE32+), `AddressOfEntryPoint`, `ImageBase`, `SectionAlignment`, `FileAlignment`, `Subsystem` (GUI, Console, Native), `DllCharacteristics` (ASLR, DEP, CFG, High Entropy VA).

### 1.2 Section Table & Anomaly Detection
Every section header is evaluated for security and structural anomalies:
- **Entropy Analysis**: Sections with Shannon entropy $> 7.2$ are flagged as packed or encrypted.
- **Permission Hazards**: Sections that are simultaneously Writable and Executable (`IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`) are flagged as critical shellcode/self-modifying code indicators (W^X violation).
- **Size Discrepancies**: VirtualSize significantly exceeding RawSize ($VSize \gg SizeOfRawData$) signals uninitialized data or runtime unpacker allocation spaces.

### 1.3 Import Address Table (IAT) Analysis
- Resolves imported DLLs and imported function names/ordinals.
- Classifies each routine into behavioral categories (Process Injection, Memory Allocation, Cryptography, Keylogging, Network Communication).
- Calculates the standard `imphash` MD5 digest for threat intelligence clustering.

### 1.4 Digital Signatures & Security Directory
- Extracts `IMAGE_DIRECTORY_ENTRY_SECURITY` certificate structures.
- Parses PKCS#7 signed data, verifying certificates, issuer identity, countersignatures, and Authenticode timestamp authority.
