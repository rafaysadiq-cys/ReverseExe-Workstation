# REVERSEX — Signature Innovation 02: Cross-Format Digital DNA

**Document Reference:** RX-INV-002  
**Concept:** Structural Fingerprinting & Cross-Artifact Relationship Discovery  
**Scope:** PE, ELF, Mach-O, Android DEX, Firmware Images, Raw Memory  

---

## 1. The Cross-Format Problem

In modern cyber defense and reverse engineering, a single threat campaign or firmware ecosystem often spans multiple disparate binary formats:
- An IoT firmware image contains a Linux MIPS kernel, BusyBox ELF binaries, and an embedded Windows-compatible management utility.
- An APT malware kit deploys a Windows PE payload, a macOS Mach-O backdoor, and an Android APK command-and-control agent sharing the exact same cryptographic constants, C2 protocol logic, and string decryption routines.

Conventional reverse engineering tools treat each file in a silo. **Cross-Format Digital DNA** in ReverseX extracts universal structural characteristics to discover lineage and shared components across completely different container formats.

---

## 2. Digital DNA Component Vectors

ReverseX computes a composite multi-dimensional DNA profile for every ingested artifact:

```text
Digital DNA Profile = {
    "hashes": {
        "sha256": "<crypto_digest>",
        "imphash": "<pe_import_hash>",
        "tlsh": "<trend_micro_locality_hash>",
        "ssdeep": "<context_triggered_piecewise_hash>"
    },
    "entropy_profile": [e_0, e_1, ..., e_n],    // 1024-byte block entropy sequence
    "semantic_strings": {
        "c2_domains": [...],
        "crypto_constants": [...],
        "unique_format_strings": [...]
    },
    "structural_ratios": {
        "code_to_data": 0.65,
        "import_density": 0.08,
        "relocation_density": 0.03
    },
    "signature_features": {
        "compiler": "MSVC 19.28",
        "packer": "None",
        "crypto_primitives": ["AES-256-CBC S-Box", "ChaCha20 QuarterRound"]
    }
}
```

---

## 3. DNA Correlation Engine

The correlation engine identifies relationships using three core comparison algorithms:

### 3.1 Block-Level Entropy Sequence Matching
Binary regions exhibiting identical entropy signatures (even when encrypted or packed with different keys) are detected via sliding cross-correlation:
$$\rho(X, Y) = \frac{\sum (X_i - \bar{X})(Y_i - \bar{Y})}{\sqrt{\sum (X_i - \bar{X})^2 \sum (Y_i - \bar{Y})^2}}$$

### 3.2 Import & Capability Topology (Imphash & Capa Hashes)
PE binaries with identical IAT layouts share identical import hashes (`imphash`), indicating code generation by the same builder or development team.

### 3.3 Embedded Component Carving & Lineage
When analyzing a firmware image or raw disk image, ReverseX scans for nested container signatures (e.g., embedded PE `MZ` headers, ELF `\x7fELF`, DEX `dex\n035`). When a nested binary is carved, its Digital DNA is registered as a child descendant, creating an immutable lineage graph linking the master firmware to the extracted binary.
