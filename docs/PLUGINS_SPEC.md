# REVERSEX — Plugin Architecture & Extension SDK

**Document Reference:** RX-PLG-001  
**Architecture:** Process-Isolated Capability-Secured Extensions  
**Supported Languages:** Python 3, C/C++ Native Shared Libraries, Rust CDylib  

---

## 1. Plugin Philosophy

ReverseX delivers an extensible architecture allowing researchers to integrate proprietary parsers, custom disassemblers, niche file format unpackers, or threat intelligence feeds without modifying core application source code.

To prevent third-party plugins from destabilizing the workstation or exfiltrating sensitive evidence:
1. **Explicit Permission Manifests**: Plugins must declare exact capabilities in a signed `manifest.json`.
2. **Worker Process Sandboxing**: Plugins execute in isolated child processes with restricted IPC interfaces.
3. **Graceful Fault Trapping**: Unhandled plugin exceptions or crashes never terminate the primary ReverseX UI.

---

## 2. Plugin Manifest Specification

Every plugin resides in its own subdirectory containing a `manifest.json`:

```json
{
  "plugin_id": "reversex.community.entropy_visualizer",
  "name": "Advanced Entropy Surface Visualizer",
  "version": "1.2.0",
  "api_version": "1.0",
  "author": "ReverseX Research Team",
  "category": "visualizer",
  "entry_point": "plugin_main.py",
  "supported_formats": ["PE32", "PE32+", "ELF64", "RAW"],
  "permissions": [
    "read_evidence",
    "create_visualizer_dock"
  ],
  "execution_mode": "in_process_worker"
}
```

### 2.1 Permitted Capabilities
- `read_evidence`: Read-only access to streaming evidence bytes.
- `write_findings`: Ability to submit findings to the investigation database.
- `create_visualizer_dock`: Permission to instantiate dockable Qt widgets.
- `network_outbound`: (Restricted) Explicit authorization to perform external threat lookups.

---

## 3. Plugin Lifecycle & IPC Flow

```mermaid
sequenceDiagram
    autonumber
    participant UI as ReverseX Host UI
    participant PM as Plugin Manager
    participant Sand as Worker Sandbox Process
    participant Ext as Plugin Code

    UI->>PM: Discover & Validate Plugins
    PM->>PM: Verify Manifest & Signatures
    PM->>Sand: Spawn Isolated Worker Process
    Sand->>Ext: Load Plugin Entry Point
    UI->>PM: Request Analysis on Evidence (EV-001)
    PM->>Sand: Transmit Read-Only Memory Handle
    Ext->>Sand: Compute Results (e.g. Custom Signatures)
    Sand->>PM: Return Structured JSON Results
    PM->>UI: Render Plugin Output in Dockable Tab
```
