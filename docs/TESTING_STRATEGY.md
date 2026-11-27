# REVERSEX — Quality Assurance & Testing Strategy

**Document Reference:** RX-TST-001  
**Frameworks:** pytest, Hypothesis (Property-Based), Benchmark Timing  
**Test Corpus:** Verified Benign Binaries, Synthetic Malformed Samples, Architecture Slices  

---

## 1. Quality Gates & Non-Negotiables

ReverseX enforces strict quality gates prior to any production code acceptance:

1. **Zero Silent Failures**: Parsers encountering unexpected byte patterns must emit explicit structured diagnostic events rather than returning truncated or empty data structures.
2. **Deterministic Hashing**: Repeated hashing of any sample must yield identical cryptographic strings across all test runs.
3. **Sub-Millisecond Parsing Gate**: Clean PE32/PE32+ files under 10 MB must parse headers, sections, exports, and imports in `< 50ms`.
4. **No UI Hangs**: The Qt event loop latency must remain under 16ms (sustaining 60 FPS) even while background threads parse multi-megabyte payloads.
5. **No Host Binary Execution**: Test suites must verify that target samples are opened strictly in read-only binary mode (`rb`), never spawned via `subprocess.Popen` or `os.system`.

---

## 2. Test Corpus Matrix

| Target Category | Test Artifact Type | Verification Objective |
| :--- | :--- | :--- |
| **PE32 / PE32+** | Valid 32-bit and 64-bit Windows executables (`calc.exe`, `notepad.exe`). | Verify DOS header, NT headers, Section RVAs, Import Address Table resolution, and entry point disassembly. |
| **Malformed PE** | Truncated section headers, invalid `e_lfanew`, out-of-bounds RVAs. | Verify graceful error trapping without process termination or segmentation faults. |
| **High Entropy** | Compressed and encrypted binary test slices. | Verify Shannon entropy calculations match mathematical reference values ($\pm 0.001$). |
| **Disassembly** | Known instruction sequences across x86, x64, ARM, ARM64. | Verify opcode decoding, jump target calculations, and mnemonic accuracy against Capstone engine. |
| **Evidence Store** | Multi-file concurrent ingestion into SQLite. | Verify ACID transaction handling, WAL log consistency, and foreign key constraints under load. |

---

## 3. Automated Test Execution Commands

```powershell
# Run full unit and integration test suite
python -m pytest tests/ -v

# Run performance benchmarks
python -m pytest tests/unit/test_performance.py -v -s

# Run parser resilience tests with synthetic malformed binaries
python -m pytest tests/unit/test_parsers_resilience.py -v
```
