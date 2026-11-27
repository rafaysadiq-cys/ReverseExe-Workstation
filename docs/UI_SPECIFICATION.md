# REVERSEX — User Interface & Workstation UX Specification

**Document Reference:** RX-UI-001  
**Aesthetic Standard:** Professional Industrial Research Workstation  
**Anti-Pattern Ban:** Strictly No AI Slop, No Marketing Gimmicks, No Cliche Emojis, No Simulated Progress Bars  

---

## 1. Visual Identity & Design Principles

ReverseX is engineered for professional reverse engineers, incident responders, malware analysts, and binary researchers. The user interface prioritizes high information density, pixel-perfect alignment, zero-latency interactions, and strict visual ergonomics.

### 1.1 Color Palette (Dark High-Density Theme)

| Semantic Element | Hex Code | Purpose |
| :--- | :--- | :--- |
| **Workspace Background** | `#121417` | Deep dark charcoal, reduces eye strain during prolonged sessions. |
| **Panel Surface** | `#1A1D21` | Secondary graphite for docks, headers, and tree structures. |
| **Active Selection / Highlight** | `#262B32` | Elevated surface for focused rows, selected tabs, and list items. |
| **Borders & Dividers** | `#2E343D` | 1px clean crisp separators, no fuzzy gradients or drop shadows. |
| **Primary Accent** | `#007ACC` / `#3794FF` | Electric blue for active state indicators, focus borders, jump links. |
| **Code & Disassembly Text** | `#D4D4D4` | High-contrast neutral light gray for instructions and strings. |
| **Offset & Hex Numbers** | `#858585` | Subdued gray for virtual addresses, offsets, and row numbers. |
| **Status: Normal / Benign** | `#4EC9B0` | Muted teal / cyan for valid structures and matched benign rules. |
| **Status: Warning / Packed** | `#CE9178` / `#DCDCAA` | Warm amber for high entropy, suspicious APIs, or packed sections. |
| **Status: Critical / Malicious** | `#F44747` | Crisp red for confirmed threat indicators and malicious patterns. |

### 1.2 Typography
- **UI Elements (Menus, Tabs, Labels)**: `Segoe UI`, `Inter`, or System Sans-Serif (9pt / 10pt regular).
- **Binary, Hex, Disassembly, Logs**: Monospace standard `Consolas`, `Cascadia Code`, or `Fira Code` (10pt regular).
- **Numbers & Offsets**: Monospace aligned with strict zero-padding (`0x00401000`).

---

## 2. Workstation Workspace Layout

The application utilizes a dockable multi-split layout allowing analysts to arrange workspaces to their multi-monitor workflows:

```text
+---------------------------------------------------------------------------------------------------+
|  [Logo] REVERSEX WORKSTATION — [Project: RX-2026-001] [Sample: target_sample.exe]      [_][O][X]  |
+---------------------------------------------------------------------------------------------------+
| File  Edit  View  Analysis  Disassembly  Memory  Network  Tools  Window  Help                     |
+---------------------------------------------------------------------------------------------------+
| [Open Sample] [New Project] [Hash Verify] [Run Disassembly] [Behavior Twin] [Export Report]       |
+--------------+----------------------------------------------------+-------------------------------+
| EVIDENCE     | WORKSPACE TABS: [Hex View] [Disasm] [Sections] ... | DIGITAL BEHAVIOR TWIN         |
| EXPLORER     |----------------------------------------------------+-------------------------------|
| > target.exe | 00000000: 4D 5A 90 00 03 00 00 00  MZ......        | [Section: .text]              |
|   - Headers  | 00000008: 04 00 00 00 FF FF 00 00  ........        |   ├── [VirtualSize: 0x1400]   |
|   - Sections | 00000010: B8 00 00 00 00 00 00 00  ........        |   └── [Entropy: 6.42] (Normal)|
|   - Imports  |----------------------------------------------------| [Imports: KERNEL32.dll]       |
|   - Exports  | DISASSEMBLY (Entry: 0x00401500):                   |   ├── CreateFileW (Filesystem)|
|   - Strings  | .text:00401500  55                push   ebp       |   ├── VirtualAllocEx (Memory) |
|              | .text:00401501  89 E5             mov    ebp, esp  |   └── InternetOpenW (Network) |
|              | .text:00401503  83 EC 18          sub    esp, 0x18 | [Threat Behavior Mapping]     |
|              | .text:00401506  C7 04 24 00 00 00 mov    [esp], 0  |   └── MITRE T1055 (Injection) |
+--------------+----------------------------------------------------+-------------------------------+
| TIMELINE & RUNTIME EVENTS                                         | JOBS & ENGINE STATUS          |
| [14:02:01.120] Loaded target_sample.exe (PE32+, 142.4 KB)         | Parser: READY (LIEF/Native)   |
| [14:02:01.145] SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4  | Capstone: x86/x64 ACTIVE      |
| [14:02:01.210] 5 Sections Parsed, High Entropy in .rsrc (7.84)    | Tasks: 0 Active, 0 Pending    |
+---------------------------------------------------------------------------------------------------+
```

---

## 3. High-Performance Virtualized Components

To maintain sub-millisecond responsiveness across files ranging from 4 KB to 2 GB:

1. **Virtualized Hex Viewer**: Renders strictly the visible viewport (~40-60 rows at a time). Byte fetching calculates offsets directly against memory-mapped buffers (`QAbstractScrollArea` + `mmap`).
2. **Synchronized Cross-Navigation**:
   - Double-clicking an imported API (e.g., `VirtualAllocEx`) in the Imports panel jumps instantly to its references in the Disassembly view.
   - Clicking a jump instruction (`jmp 0x00401820`) navigates the instruction view and updates the raw hex offset in parallel.
3. **Hardware-Accelerated Control Flow Graphs**:
   - Uses Qt Graphics View framework with level-of-detail (LOD) downsampling for massive basic block graphs.

---

## 4. Branding & Logo Integration

The application identity is anchored by the authentic logo asset:
- **Source**: `ReverseX Logo.png` located in the root repository.
- **Application Window Icon**: High-resolution icon scaled for Windows Taskbar, Titlebar, and Splash Screen.
- **Header & About Dialog**: Integrated branding maintaining clean monochrome/electric accents without obscuring functional workspace real estate.
