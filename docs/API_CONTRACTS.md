# REVERSEX — Engine API Contracts & IPC Protocols

**Document Reference:** RX-API-001  
**Communication Model:** Process-Isolated JSON-RPC over Standard I/O / Shared Memory Handles  
**Failure Semantics:** Fail-Safe Isolation, Non-Crashing Worker Recovery  

---

## 1. Adapter Manager Architecture

External reverse-engineering engines (Ghidra, Volatility 3, Frida, JADX, Binwalk) communicate with the ReverseX Core exclusively through standardized adapters implementing the `IEngineAdapter` interface.

```mermaid
graph TD
    UI[ReverseX Application Core] --> EAM[Engine Adapter Manager]
    EAM -->|Process Pipe (JSON-RPC)| AGhidra[Ghidra Headless Adapter]
    EAM -->|Process Pipe (JSON-RPC)| AVol[Volatility 3 Adapter]
    EAM -->|Process Pipe (JSON-RPC)| AFrida[Frida Dynamic Adapter]
    EAM -->|Direct C/Python FFI| ACapstone[Capstone Disassembly Adapter]
    EAM -->|Direct C/Python FFI| APE[PE Parser Native Adapter]
```

---

## 2. Standard Adapter Interface

Every analysis adapter implements the following lifecycle and execution contract:

```python
class IEngineAdapter(ABC):
    @abstractmethod
    def get_engine_name(self) -> str:
        """Returns unique identifier e.g. 'ghidra', 'capstone'."""
        pass

    @abstractmethod
    def check_availability(self) -> EngineStatus:
        """Verifies binary existence, version string, and execution prerequisites."""
        pass

    @abstractmethod
    def execute_analysis(self, target_path: str, params: dict) -> AnalysisResult:
        """Executes analysis job synchronously or asynchronously via worker process."""
        pass
```

### 2.1 Engine Status Envelope
```json
{
  "engine_id": "ghidra",
  "name": "Ghidra Headless Decompiler",
  "version": "11.1.2",
  "status": "READY",
  "capabilities": ["decompile_x86", "decompile_x64", "decompile_arm"],
  "error_message": null
}
```

---

## 3. Worker Process IPC Protocol

When an analysis task requires process isolation (e.g. parsing untrusted malformed structures or running third-party scripts), communication uses length-prefixed JSON frames:

### 3.1 Job Request Frame
```json
{
  "jsonrpc": "2.0",
  "method": "analyze_pe_structure",
  "params": {
    "file_path": "C:\\Cases\\Case1\\evidence\\sample.exe",
    "extract_iat": true,
    "calculate_entropy": true,
    "entropy_block_size": 1024
  },
  "id": 1001
}
```

### 3.2 Response Frame
```json
{
  "jsonrpc": "2.0",
  "result": {
    "status": "SUCCESS",
    "execution_time_ms": 14.2,
    "sections_count": 5,
    "entry_point_rva": 4096,
    "imports_count": 38
  },
  "id": 1001
}
```
