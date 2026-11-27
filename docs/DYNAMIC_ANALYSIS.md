# REVERSEX — Dynamic Analysis & Sandboxed Runtime Monitoring

**Document Reference:** RX-DYN-001  
**Execution Environment:** Disposable Virtual Machine / Windows Sandbox Boundary  
**Telemetry Sinks:** Process Lifecycle, Module Loads, Filesystem Events, Registry Writes, Network Streams  

---

## 1. Safety & Isolation Guarantee

ReverseX strictly enforces that untrusted or potentially malicious samples are never executed on the analyst's host operating system. Dynamic monitoring occurs inside disposable virtual machine environments (Hyper-V or QEMU) or isolated Windows Sandbox instances.

```mermaid
flowchart TD
    HostUI["ReverseX Host UI (Analyst Machine)"]
    IsoChan["Isolated Named Pipe / Host-Only Network"]
    VM["Disposable Analysis VM (Hyper-V / Sandbox)"]
    Agent["ReverseX Guest Monitor Agent"]
    Target["Untrusted Target Executable"]
    
    HostUI -->|Stage Sample & Revert Snapshot| VM
    VM -->|Launch Target under Hook| Agent
    Agent -->|Inject API Hooks / ETW Monitor| Target
    Target -->|Execute Behavior| Agent
    Agent -->|Stream Telemetry Events| IsoChan
    IsoChan -->|Correlate Events| HostUI
    HostUI -->|Tear Down / Revert VM| VM
```

---

## 2. Monitored Telemetry Categories

### 2.1 Process & Thread Activity
- Parent-child process tree relationships (`CreateProcessW`, `ShellExecute`).
- Thread injection events (`CreateRemoteThread`, `QueueUserAPC`, `SetThreadContext`).
- Command-line arguments and process termination codes.

### 2.2 Filesystem & Registry Mutations
- File creation, modification, and dropping of payloads in temporary/startup folders.
- Registry keys created for persistence (`CurrentVersion\Run`, Services, Scheduled Tasks).

### 2.3 Network Communication
- Outbound socket connections (`connect`, `send`, `recv`).
- DNS lookup queries and HTTP/HTTPS request headers.
- PCAP capture synchronization matching packet streams to process PIDs.

---

## 3. Dynamic to Static Correlation

Telemetry events streamed from the guest agent are matched against the static binary model in ReverseX:
- When a `CreateFileW` event occurs, the engine correlates the caller address with the disassembled basic block and identifies the originating function in the Digital Behavior Twin.
