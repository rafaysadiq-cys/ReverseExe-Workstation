<p align="center">
  <img src="ReverseX%20Logo.png" alt="ReverseExe Logo" width="96" />
</p>

<h1 align="center">ReverseExe</h1>

<p align="center">
  <strong>Offline-First Reverse Engineering &amp; Digital Intelligence Workstation</strong>
</p>

<p align="center">
  <a href="https://github.com/rafaysadiq-cys/ReverseExe/releases/latest">
    <img src="https://img.shields.io/badge/Download-ReverseExe.exe%20(v1.0.0)-715A5A?style=for-the-badge" alt="Download ReverseExe.exe" />
  </a>
  <img src="https://img.shields.io/badge/Platform-Windows%20x64-37353E?style=for-the-badge" alt="Platform Windows x64" />
  <img src="https://img.shields.io/badge/Python-3.11%2B-44444E?style=for-the-badge" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Tests-50%20Passed-2E7D32?style=for-the-badge" alt="50 Tests Passed" />
</p>

---

## Overview

**ReverseExe** is a local desktop workstation for inspecting Windows (`.exe`, `.dll`, `.sys`) and Linux (`.elf`, `.so`) programs without uploading files to external cloud services. It brings static file triage, disassembly, visual flow graphs, C pseudocode reconstruction, safe binary patching, security auditing, and isolated dynamic testing together in one unified PySide6 interface.

All core analysis runs offline on your machine. Original executable files remain read-only, analysis history is stored locally in SQLite WAL mode, and untrusted binaries run inside isolated sandbox boundaries.

---

## Quick Start

### Option 1: Standalone Windows Executable (No Python Required)
1. Download **`ReverseExe.exe`** from the [**Latest Release**](https://github.com/rafaysadiq-cys/ReverseExe/releases/latest).
2. Double-click `ReverseExe.exe` (accept the Windows UAC prompt so sandbox and system-level checks have required permissions).
3. Drag and drop any PE or ELF binary onto the Welcome screen to begin.

### Option 2: Run from Source
```bash
git clone https://github.com/rafaysadiq-cys/ReverseExe.git
cd ReverseExe
pip install -r requirements.txt
set PYTHONPATH=src
python app/main.py
```
On Windows, you can also launch directly via `run.bat`.

---

## Workstation Tabs (16 Integrated Views)

| # | Tab | Shortcut | Purpose |
|---|---|---|---|
| 1 | **Welcome / Start** | — | Drag-and-drop binary loading with Format Gate magic-byte validation |
| 2 | **Overview & Triage** | `F1` | File hashes (MD5, SHA-1, SHA-256, SHA-512, Imphash), entropy, and mitigations |
| 3 | **Section Headers** | `F12` | Memory layout bar, per-section entropy, and W^X (`RWX`) hazard detection |
| 4 | **Imports & Dynamic APIs** | `F11` | PE Import Address Table viewer and stripped ELF `0x0F 0x05` syscall decoder |
| 5 | **Strings Listing** | `F9` | ASCII / UTF-16LE string extraction with URL, IP, and command indicator filters |
| 6 | **Functions & Symbols** | `F8` | Discovered routines with instruction and basic-block counts |
| 7 | **Disassembly Listing** | `F2` | Capstone x86/x64 instruction decoding with hex jump and mnemonic search |
| 8 | **Control Flow Graph** | `Space` | Basic-block flowchart with orthogonal gutter edge routing |
| 9 | **Interactive Call Graph** | `F4` | Switchable **Tree Layout** and **Radial Network** of real call targets |
| 10 | **C Pseudocode** | `F5` | Reconstructed C-style logic with line numbers, Clean Logic filter, and symbol jump |
| 11 | **Hex Viewer & Patcher** | `F3` | Read-only `mmap` hex canvas, live byte inspector, NOP fill, jump inversion, and custom hex patches |
| 12 | **Behavior Analysis** | `F10` | Digital Behavior Twin correlating structural evidence to MITRE ATT&CK techniques |
| 13 | **Vulnerability Audit** | `F6` | Local MITRE CWE / CVSS v3.1 routine scanner and semantic name suggestions |
| 14 | **Dynamic Sandbox** | `F7` | Three-tier isolated execution, event timeline, Virtual CPU register trace, and telemetry |
| 15 | **Executive Audit Report** | — | Consolidated dashboard with standalone **HTML**, **Markdown (`.md`)**, and **JSON** export |
| 16 | **Guide** | — | Searchable step-by-step walkthrough for every tab |

---

## Three-Tier Dynamic Sandbox

| Tier | Target Format | Isolation Mechanism |
|---|---|---|
| **Tier 1: Docker Container** | Linux ELF | `--network=none`, `--read-only`, `--cap-drop=ALL`, 256 MB RAM, 32 PID limit |
| **Tier 2: Virtual CPU** | Linux ELF / PE (Offline) | In-memory Capstone instruction stepping and register/syscall tracing |
| **Tier 3: Win32 Job Object** | Windows PE | Disposable temp directory, sanitized env, 256 MB memory cap, 8-process limit, kill-on-close |

---

## Project Structure

```text
ReverseExe/
├── app/                 # Application entry point (main.py)
├── crates/              # Rust core library crate
├── docs/                # Technical architecture & specification docs
├── ReverseExe_Docs/     # Project Proposal, Technical Report, and Presentation
├── scripts/             # Build and packaging scripts
├── src/reversex/        # Core parsers, disassembly, sandbox, intelligence, and PySide6 UI
├── tests/unit/          # Automated pytest unit and GUI test suite
├── website/             # Static landing page for ReverseExe
├── ReverseExe.spec      # PyInstaller single-file build specification (UAC + icon)
├── requirements.txt     # Python dependencies
└── run.bat              # Windows quick launcher
```

---

## Verification

Run the automated test suite from the repository root:

```bash
set PYTHONPATH=src
python -m pytest tests/unit -p no:cacheprovider -q
```

Latest verified result: **50 passed**.
