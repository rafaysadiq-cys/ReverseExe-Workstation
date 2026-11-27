# REVERSEX — Signature Innovation 03: Static vs Runtime Truth Engine

**Document Reference:** RX-INV-003  
**Concept:** Differential Behavioral Verification between Compiled Potential and Observed Execution  
**Goal:** Elimination of Hallucinatory Forensics and False Assumptions  

---

## 1. The Reality Gap in Binary Analysis

A core flaw in contemporary reverse-engineering tools is the conflation of **potential** with **actuality**:
- An executable statically imports `ws2_32.dll!connect` and contains hardcoded IP addresses. Many automated analysis systems report: *"Malware communicates with 198.51.100.1"*.
- In truth, the binary may execute an anti-sandbox check (e.g. `IsDebuggerPresent` or checking mouse movement), detect the analysis environment, and terminate immediately without opening a single network socket.

Conversely:
- A packed or reflective-loading binary contains zero static imports for networking or process injection.
- At runtime, it resolves APIs dynamically via `LoadLibraryA` / `GetProcAddress` or direct syscalls, injecting code into `svchost.exe`.

ReverseX's **Static vs Runtime Truth Engine** formalizes this distinction into an explicit 4-quadrant verification matrix.

---

## 2. The 4-Quadrant Truth Matrix

```text
                     STATICALLY PRESENT IN BINARY?
                         YES                 NO
                 +-------------------+-------------------+
                 |                   |                   |
            YES  |    QUADRANT 1     |    QUADRANT 2     |
                 | ACTIVE CONFIRMED  | EVASIVE / DYNAMIC |
OBSERVED AT      |  Both Statically  |  Dynamically      |
RUNTIME?         |  Declared and     |  Resolved or      |
                 |  Observed Active  |  Injected         |
                 +-------------------+-------------------+
                 |                   |                   |
            NO   |    QUADRANT 3     |    QUADRANT 4     |
                 | DORMANT / GUARDED |      ABSENT       |
                 | Statically Present|  Neither Declared |
                 |  But Not Executed |   Nor Observed    |
                 +-------------------+-------------------+
```

### 2.1 Quadrant 1: Active Confirmed
- **Criteria**: Artifact is visible in static analysis (e.g. `CreateFileW("C:\\Windows\\mal.dll")`) AND was observed during monitored execution.
- **Verdict**: Verified functional behavior with high confidence.

### 2.2 Quadrant 2: Evasive / Dynamic (High Threat Severity)
- **Criteria**: Action observed at runtime (e.g. injected thread into `explorer.exe`) was NOT present in static IAT or visible strings.
- **Verdict**: Strong indicator of runtime evasion, unpacking, reflective DLL loading, or shellcode execution.

### 2.3 Quadrant 3: Dormant / Guarded (Critical Investigation Lead)
- **Criteria**: Capability exists in code (e.g. ransomware encryption loop with `CryptEncrypt`), but zero file modifications were recorded.
- **Verdict**: Investigation prompt: What execution guard prevented detonation? (e.g. Command-line switch required, date trigger, sandbox detection, missing C2 key).

### 2.4 Quadrant 4: Absent
- **Criteria**: Neither declared nor observed.

---

## 3. Evidence Audit Log Output

When generating reports, ReverseX outputs explicit truth differentials:

```json
{
  "truth_assessment": {
    "capability": "Network Communication",
    "static_evidence": {
      "imported_apis": ["ws2_32.dll:connect", "ws2_32.dll:send"],
      "hardcoded_strings": ["http://c2.evil-corp.net:8080/sync"],
      "status": "PRESENT"
    },
    "runtime_evidence": {
      "dns_queries": [],
      "tcp_connections": [],
      "status": "NOT_OBSERVED"
    },
    "classification": "DORMANT_OR_EVASIVE",
    "analyst_lead": "Binary contains networking capabilities but did not trigger network traffic during execution. Inspect anti-analysis routines or conditional command-line checks at sub_004018A0."
  }
}
```
