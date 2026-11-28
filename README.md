<p align="center">
  <img src="ReverseX%20Logo.png" alt="ReverseExe Logo" width="96" />
</p>

<h1 align="center">ReverseExe</h1>

<p align="center">
  <strong>Offline-First Binary Inspection &amp; Safe Execution Workstation</strong>
</p>

<p align="center">
  <a href="https://github.com/rafaysadiq-cys/ReverseExe---Workstation/releases/latest">
    <img src="https://img.shields.io/badge/Download-ReverseExe.exe%20(v1.0.0)-715A5A?style=for-the-badge" alt="Download ReverseExe.exe" />
  </a>
  <img src="https://img.shields.io/badge/Platform-Windows%20x64-37353E?style=for-the-badge" alt="Platform Windows x64" />
  <img src="https://img.shields.io/badge/Mode-100%25%20Offline-44444E?style=for-the-badge" alt="100% Offline" />
</p>

---

## Download &amp; Launch

1. Download **`ReverseExe.exe`** from [**Releases (v1.0.0)**](https://github.com/rafaysadiq-cys/ReverseExe---Workstation/releases/latest/download/ReverseExe.exe).
2. Double-click `ReverseExe.exe` and accept the Windows UAC prompt so isolated sandbox checks run with required permissions.
3. Drag and drop any Windows PE (`.exe`, `.dll`, `.sys`) or Linux ELF (`.elf`, `.so`) file onto the Welcome screen.

---

## Key Capabilities

- **Triage &amp; Provenance:** MD5, SHA-1, SHA-256, SHA-512, Imphash, Shannon entropy, and OS mitigation checks (ASLR, DEP/NX, CFG, SafeSEH, Authenticode).
- **Static &amp; Visual Analysis:** Section headers with W^X (`RWX`) alerts, PE IAT + stripped ELF syscall decoding, searchable strings, disassembly, orthogonal Control Flow Graphs, Tree &amp; Radial Call Graphs, and C pseudocode.
- **Non-Destructive Hex Patcher:** Read-only memory-mapped hex viewer with live integer decoding, NOP fill, conditional jump inversion, and separate patched binary export.
- **Behavior Twin &amp; CWE Audit:** Evidence-backed MITRE ATT&amp;CK findings and offline CWE/CVSS v3.1 routine scanning.
- **Three-Tier Dynamic Sandbox:** Isolated execution across Docker (`--network=none`), in-memory Virtual CPU register tracing, and Win32 Job Objects.
- **Executive Audit Reports &amp; Built-In Guide:** Export standalone HTML, Markdown (`.md`), and JSON reports, with an interactive **Guide** tab inside the app.

