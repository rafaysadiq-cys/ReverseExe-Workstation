# REVERSEX — Performance Optimization & High-Throughput Engineering

**Document Reference:** RX-PRF-001  
**Target:** Sub-Millisecond Binary Triage, Zero-Jank UI (60 FPS), Memory-Mapped Large File I/O  
**Benchmarking Suite:** Nanosecond High-Resolution Timers (`time.perf_counter_ns`)  

---

## 1. Performance Mandates

Reverse engineering workstations often freeze or crash when loading multi-hundred-megabyte binary dumps, raw memory images, or large firmware files. ReverseX enforces strict engineering constraints to guarantee instant responsiveness:

1. **Zero Full-File Heap Buffering**: Files are accessed via OS memory mapping (`mmap`). Navigating to offset `0x40000000` in a 2 GB file consumes only the virtual page table translation overhead, keeping physical RAM usage minimal.
2. **Sub-Millisecond Metadata Extraction**: Standard PE/COFF and ELF headers must be decoded in $< 5 \text{ ms}$.
3. **Decoupled Main Thread**: Heavy operations (streaming hashing, disassembly loops, graph layout algorithms) execute strictly on dedicated background workers.
4. **Virtualized UI Views**: Hex listings and instruction tables render strictly the rows within the visible bounding rectangle ($~50$ items).

---

## 2. Memory-Mapped Virtualized Hex Engine

Instead of allocating a giant byte array or reading entire files into Python string objects:

```text
File on Disk (e.g. 500 MB)
     │
     ▼  OS Memory Mapping (mmap)
Virtual Memory Address Space
     │
     ▼  Page Window (e.g. 64 KB cached chunk)
ReverseX Hex Viewport (Visible Rows: 40 lines x 16 bytes = 640 bytes)
```

The viewport requests strictly the byte slice `buffer[offset : offset + length]` as the user scrolls, yielding consistent 60 FPS frame rates regardless of total file size.

---

## 3. Streaming Cryptographic Hashing

To avoid loading large binaries into RAM during hashing:
- Hashing uses a streaming chunk buffer of $64 \text{ KB}$ ($65,536 \text{ bytes}$).
- SHA-256, SHA-512, and MD5 digests are computed concurrently in a single sequential pass across disk blocks, maximizing sequential NVMe read throughput.

---

## 4. Multi-Threaded Task Scheduling

Tasks are dispatched via `QThreadPool` and isolated worker processes:
- `PRIORITY_HIGH`: User navigation requests (Hex jump, disassembly view jump).
- `PRIORITY_NORMAL`: Initial header parsing and symbol resolution.
- `PRIORITY_BACKGROUND`: Full file entropy mapping, string carving, and graph correlation.
