# REVERSEX — Analyst User Guide & Operational Manual

**Document Reference:** RX-USR-001  
**Target Audience:** Malware Analysts, Reverse Engineers, DFIR Investigators  
**User Interaction Standard:** Minimal Wordiness, High Ergonomics, Direct Keyboard Shortcuts  

---

## 1. Quickstart Workflow

```text
[Launch ReverseX] -> [New Project] -> [Import Target Sample] -> [Review File DNA & Twin] -> [Disassemble / Hex Inspect] -> [Export Verified Report]
```

### 1.1 Ingesting a Target Sample
1. Launch ReverseX: `python app/main.py`.
2. Click **File -> New Project** (`Ctrl+N`), enter the Case ID (e.g. `CASE-2026-X1`), and choose a storage directory.
3. Drag and drop any executable, firmware slice, memory dump, or PCAP directly into the **Evidence Explorer** pane (or click **File -> Import Sample** / `Ctrl+O`).
4. ReverseX instantly computes cryptographic hashes (SHA-256, SHA-512, MD5), detects magic byte format, measures entropy, and flags security status without blocking the UI.

---

## 2. Navigating the Workstation

### 2.1 Virtual Hex Editor
- **Navigation**: Use `PageUp`, `PageDown`, `Up`, `Down`, or press `Ctrl+G` to enter an arbitrary byte offset or virtual address (e.g. `0x00401000`).
- **Inspection**: Select any byte range to view raw integer conversions (8-bit, 16-bit, 32-bit, 64-bit; Little Endian and Big Endian).
- **Search**: Press `Ctrl+F` to open the pattern search bar (supports ASCII text, Unicode, or raw hex bytes such as `4D 5A 90 00`).

### 2.2 PE Format Inspection
- Select the **Sections** tab to inspect PE section names, Virtual Sizes, Raw Offsets, and individual section entropy ratings. High entropy sections ($> 7.2$) are flagged in warm amber.
- Select the **Imports & APIs** tab to view declared dynamic libraries and imported routines grouped by behavioral categories (Process Injection, Network Sockets, Memory Allocation, Filesystem Operations).

### 2.3 Interactive Disassembly & Code Lab
- Double-click any function in the **Symbol Tree** to jump immediately to its disassembly.
- Press `Space` to toggle between linear disassembly listing and basic-block Control Flow Graph (CFG) view.
- Cross-references (Xrefs) to an API or string are displayed inline; press `X` on any symbol to open the Xref reference dialog.

### 2.4 Digital Behavior Twin
- Navigate to the **Digital Behavior Twin** dock panel to see the living graph of how the executable's sections, functions, imported APIs, and findings correlate.
- Clicking any node automatically focuses its corresponding source in the hex editor or disassembly window.

---

## 3. Keyboard Shortcuts Reference

| Shortcut | Action Description |
| :--- | :--- |
| `Ctrl + N` | Create a new investigation project. |
| `Ctrl + O` | Import and register new target evidence. |
| `Ctrl + S` | Save investigation project state and annotations. |
| `Ctrl + G` | Jump to byte offset or Virtual Address (VA / RVA). |
| `Ctrl + F` | Open byte-level and text search. |
| `Space` | Toggle Disassembly / Graph View. |
| `X` | Open Cross-References (Xref) for selected symbol. |
| `F5` | Decompile current function into pseudocode. |
| `Ctrl + R` | Compile and export verified investigation report. |
