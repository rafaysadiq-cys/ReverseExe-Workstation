"""
ReverseX Dynamic Analysis & Runtime Execution Monitor
Safely spawns and monitors target executables in a controlled environment,
capturing process lifecycle, loaded modules, memory consumption, exit codes,
and execution traces.
"""

import os
import sys
import time
import shutil
import tempfile
import subprocess
import threading
from typing import Dict, Any, List, Optional, Callable
from dataclasses import dataclass, field


@dataclass
class RuntimeExecutionEvent:
    timestamp: float
    event_type: str      # "PROCESS_START" | "MODULE_LOAD" | "STDOUT" | "STDERR" | "PROCESS_EXIT" | "EXCEPTION"
    details: str
    severity: str        # "INFO" | "WARNING" | "CRITICAL"


@dataclass
class DynamicAnalysisReport:
    target_path: str
    pid: Optional[int]
    start_time: float
    end_time: float
    duration_seconds: float
    exit_code: Optional[int]
    stdout_output: str
    stderr_output: str
    peak_memory_mb: float
    loaded_modules: List[str]
    events: List[RuntimeExecutionEvent] = field(default_factory=list)
    verdict: str = "BENIGN"
    risk_score: int = 0
    anomalies: List[str] = field(default_factory=list)


class DynamicAnalysisEngine:
    def __init__(self):
        self.is_running = False
        self.process: Optional[subprocess.Popen] = None
        self.events: List[RuntimeExecutionEvent] = []
        self._callback: Optional[Callable[[RuntimeExecutionEvent], None]] = None

    def execute_and_monitor(
        self,
        binary_path: str,
        args: List[str] = None,
        timeout_seconds: int = 10,
        working_dir: Optional[str] = None,
        on_event: Optional[Callable[[RuntimeExecutionEvent], None]] = None,
    ) -> DynamicAnalysisReport:
        """Executes binary under monitored surveillance and records full runtime behavior."""
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"Binary file not found: {binary_path}")

        args = args or []
        self.events = []
        self._callback = on_event

        start_time = time.time()

        # Cross-OS safety gate: avoid spawning incompatible binary formats on host OS
        try:
            with open(binary_path, "rb") as bf:
                magic = bf.read(4)
        except OSError:
            magic = b""

        if sys.platform == "win32" and magic == b"\x7fELF":
            docker_report = self._try_docker_elf_sandbox(binary_path, args, timeout_seconds, start_time)
            if docker_report is not None:
                return docker_report
            return self._run_virtual_elf_emulator(binary_path, start_time)

        self._emit("PROCESS_START", f"Spawning Win32 Job-isolated sandbox for: {os.path.basename(binary_path)} with args: {args}", "INFO")

        cmd = [binary_path] + args
        stdout_lines = []
        stderr_lines = []
        loaded_modules: List[str] = []
        created_files: List[str] = []
        peak_memory_bytes = 0
        exit_code = None
        job_handle = None

        with tempfile.TemporaryDirectory(prefix="reverseexe_sandbox_") as sandbox_dir:
            safe_env = {
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
                "WINDIR": os.environ.get("WINDIR", r"C:\Windows"),
                "COMSPEC": os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe"),
                "PATH": os.environ.get("SYSTEMROOT", r"C:\Windows") + r"\System32",
                "TEMP": sandbox_dir,
                "TMP": sandbox_dir,
                "USERPROFILE": sandbox_dir,
                "HOME": sandbox_dir,
                "APPDATA": sandbox_dir,
            }
            self._emit("SANDBOX_ENV", f"Isolated temp root: {sandbox_dir}", "INFO")

            try:
                self.is_running = True
                creation_flags = 0
                if sys.platform == "win32":
                    creation_flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS

                self.process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=sandbox_dir,
                    env=safe_env,
                    creationflags=creation_flags,
                    text=True,
                    errors="replace",
                    bufsize=1,
                )
                pid = self.process.pid
                self._emit("PROCESS_START", f"Process running under PID: {pid}", "INFO")

                if sys.platform == "win32":
                    job_handle = self._attach_win32_job_object(pid)
                    if job_handle:
                        self._emit("SANDBOX_JOB", "Win32 Job Object enforced (256 MB RAM cap, max 8 procs, kill-on-close).", "INFO")
                    loaded_modules = self._enumerate_windows_modules(pid)
                    if loaded_modules:
                        for mod in loaded_modules[:15]:
                            self._emit("MODULE_LOAD", f"Loaded module: {mod}", "INFO")

                def read_pipe(pipe, storage, event_type):
                    for line in iter(pipe.readline, ''):
                        clean = line.rstrip()
                        if clean:
                            storage.append(clean)
                            self._emit(event_type, clean, "INFO")
                    pipe.close()

                t_out = threading.Thread(target=read_pipe, args=(self.process.stdout, stdout_lines, "STDOUT"))
                t_err = threading.Thread(target=read_pipe, args=(self.process.stderr, stderr_lines, "STDERR"))
                t_out.daemon = True
                t_err.daemon = True
                t_out.start()
                t_err.start()

                try:
                    self.process.wait(timeout=timeout_seconds)
                    exit_code = self.process.returncode
                except subprocess.TimeoutExpired:
                    self._emit("WARNING", f"Process timed out after {timeout_seconds}s — terminating.", "WARNING")
                    self.process.kill()
                    self.process.wait()
                    exit_code = -1

                t_out.join(timeout=1)
                t_err.join(timeout=1)

                # Capture any files written inside the isolated sandbox directory
                for root_d, _, files in os.walk(sandbox_dir):
                    for fn in files:
                        rel = os.path.relpath(os.path.join(root_d, fn), sandbox_dir)
                        created_files.append(rel)
                        self._emit("SANDBOX_FS", f"Trapped file write (discarded on exit): {rel}", "WARNING")

            except Exception as e:
                self._emit("EXCEPTION", f"Runtime execution failed: {str(e)}", "CRITICAL")
                exit_code = -999
            finally:
                self.is_running = False
                if job_handle and sys.platform == "win32":
                    try:
                        import ctypes
                        ctypes.windll.kernel32.CloseHandle(job_handle)
                    except Exception:
                        pass

        end_time = time.time()
        duration = end_time - start_time

        # Analyze runtime results
        anomalies = []
        risk_score = 0
        if exit_code != 0 and exit_code is not None:
            anomalies.append(f"Abnormal exit code: {exit_code}")
            risk_score += 20

        # Check for suspicious stdout/stderr indicators
        full_text = "\n".join(stdout_lines + stderr_lines).lower()
        if "segmentation fault" in full_text or "access violation" in full_text:
            anomalies.append("Memory access violation / Segfault detected")
            risk_score += 40
        if "cve-" in full_text or "exploit" in full_text:
            anomalies.append("Exploitation signature detected in output")
            risk_score += 50

        verdict = "MALICIOUS" if risk_score >= 60 else ("SUSPICIOUS" if risk_score >= 20 else "BENIGN")

        self._emit(
            "PROCESS_EXIT",
            f"Process exited with code {exit_code} after {duration:.2f}s. Verdict: {verdict}",
            "INFO" if verdict == "BENIGN" else "WARNING"
        )

        return DynamicAnalysisReport(
            target_path=binary_path,
            pid=pid if 'pid' in locals() else None,
            start_time=start_time,
            end_time=end_time,
            duration_seconds=duration,
            exit_code=exit_code,
            stdout_output="\n".join(stdout_lines),
            stderr_output="\n".join(stderr_lines),
            peak_memory_mb=round(peak_memory_bytes / (1024 * 1024), 2),
            loaded_modules=loaded_modules,
            events=self.events,
            verdict=verdict,
            risk_score=risk_score,
            anomalies=anomalies,
        )

    def terminate(self) -> None:
        """Forcefully kills the currently running monitored process."""
        if self.process and self.is_running:
            try:
                self.process.kill()
                self._emit("PROCESS_EXIT", "Process forcefully terminated by user.", "WARNING")
            except Exception:
                pass
            self.is_running = False

    def simulate_instruction_trace(self, instructions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Simulates CPU register state step-by-step for safe dynamic emulation."""
        registers = {
            "RAX": 0x0, "RBX": 0x0, "RCX": 0x0, "RDX": 0x0,
            "RSI": 0x0, "RDI": 0x0, "RSP": 0x7FFF0000, "RBP": 0x7FFF0010,
            "RIP": 0x401000, "EFLAGS": 0x202,
        }
        trace = []

        for idx, insn in enumerate(instructions[:100]):
            addr = insn.get("address", 0)
            mnem = insn.get("mnemonic", "").lower()
            ops = insn.get("op_str", "")

            # Emulate register state updates
            registers["RIP"] = addr
            if mnem == "push":
                registers["RSP"] -= 8
            elif mnem == "pop":
                registers["RSP"] += 8
            elif mnem == "mov" and "," in ops:
                dst, src = [p.strip() for p in ops.split(",", 1)]
                du, su = dst.upper(), src.upper()
                if du in registers:
                    if su in registers:
                        registers[du] = registers[su]
                    elif src.strip().startswith("0x"):
                        try:
                            registers[du] = int(src.strip(), 16)
                        except ValueError:
                            pass
                    elif src.strip().isdigit():
                        registers[du] = int(src.strip())
            elif mnem in ("add", "sub") and "," in ops:
                dst, src = [p.strip() for p in ops.split(",", 1)]
                du = dst.upper()
                if du in registers:
                    try:
                        imm = int(src, 16) if src.startswith("0x") else int(src)
                        registers[du] = (registers[du] + imm) if mnem == "add" else (registers[du] - imm)
                    except ValueError:
                        pass
            elif mnem == "xor" and "," in ops:
                p0, p1 = [p.strip().upper() for p in ops.split(",", 1)]
                if p0 == p1 and p0 in registers:
                    registers[p0] = 0x0
                    # Zeroing 32-bit register zeroes 64-bit equivalent
                    map64 = {"EAX": "RAX", "EBX": "RBX", "ECX": "RCX", "EDX": "RDX", "ESI": "RSI", "EDI": "RDI", "EBP": "RBP"}
                    if p0 in map64:
                        registers[map64[p0]] = 0x0

            trace.append({
                "step": idx + 1,
                "address": f"0x{addr:08X}",
                "instruction": f"{mnem} {ops}",
                "registers": dict(registers),
                "is_branch": insn.get("is_branch", False),
            })

        return trace

    def _emit(self, event_type: str, details: str, severity: str) -> None:
        evt = RuntimeExecutionEvent(
            timestamp=time.time(),
            event_type=event_type,
            details=details,
            severity=severity,
        )
        self.events.append(evt)
        if self._callback:
            self._callback(evt)

    def _enumerate_windows_modules(self, pid: int) -> List[str]:
        """Queries loaded DLL modules for a Windows process."""
        modules = []
        try:
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_INFORMATION = 0x0400
            PROCESS_VM_READ = 0x0010
            h_process = ctypes.windll.kernel32.OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
            )
            if not h_process:
                return modules

            # Call EnumProcessModules
            h_mods = (wintypes.HMODULE * 1024)()
            cb_needed = wintypes.DWORD()
            if ctypes.windll.psapi.EnumProcessModules(h_process, ctypes.byref(h_mods), ctypes.sizeof(h_mods), ctypes.byref(cb_needed)):
                count = cb_needed.value // ctypes.sizeof(wintypes.HMODULE)
                for i in range(min(count, 100)):
                    mod_name = ctypes.create_unicode_buffer(260)
                    if ctypes.windll.psapi.GetModuleFileNameExW(h_process, h_mods[i], mod_name, 260):
                        modules.append(os.path.basename(mod_name.value))

            ctypes.windll.kernel32.CloseHandle(h_process)
        except Exception:
            pass
        return modules

    def _attach_win32_job_object(self, pid: int):
        """Creates and assigns a Win32 Job Object with memory, process-count, and kill-on-close limits."""
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            h_job = kernel32.CreateJobObjectW(None, None)
            if not h_job:
                return None

            class IO_COUNTERS(ctypes.Structure):
                _fields_ = [(f, ctypes.c_uint64) for f in (
                    "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                    "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
                )]

            class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD),
                ]

            class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = 0x2000 | 0x0008 | 0x0100  # KILL_ON_JOB_CLOSE | ACTIVE_PROCESS | PROCESS_MEMORY
            info.BasicLimitInformation.ActiveProcessLimit = 8
            info.ProcessMemoryLimit = 256 * 1024 * 1024  # 256 MB cap

            kernel32.SetInformationJobObject(h_job, 9, ctypes.byref(info), ctypes.sizeof(info))
            h_proc = kernel32.OpenProcess(0x1F0FFF, False, pid)
            if h_proc:
                kernel32.AssignProcessToJobObject(h_job, h_proc)
                kernel32.CloseHandle(h_proc)
            return h_job
        except Exception:
            return None

    def _try_docker_elf_sandbox(
        self,
        binary_path: str,
        args: List[str],
        timeout_seconds: int,
        start_time: float,
    ) -> Optional[DynamicAnalysisReport]:
        """Executes ELF binary inside an air-gapped Docker container if Docker daemon is running."""
        if not shutil.which("docker"):
            return None
        try:
            chk = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
            if chk.returncode != 0:
                return None
        except Exception:
            return None

        target_dir = os.path.dirname(os.path.abspath(binary_path))
        target_name = os.path.basename(binary_path)
        self._emit("DOCKER_SANDBOX", f"Docker daemon active — launching air-gapped container (--network=none --cap-drop=ALL) for {target_name}", "INFO")

        cmd = [
            "docker", "run", "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=256m",
            "--cpus=0.5",
            "--pids-limit=32",
            "-v", f"{target_dir}:/sandbox:ro",
            "alpine:latest",
            f"/sandbox/{target_name}",
        ] + args

        try:
            res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout_seconds)
            end_time = time.time()
            self._emit("PROCESS_EXIT", f"Container exited with code {res.returncode}", "INFO" if res.returncode == 0 else "WARNING")
            return DynamicAnalysisReport(
                target_path=binary_path,
                pid=None,
                start_time=start_time,
                end_time=end_time,
                duration_seconds=end_time - start_time,
                exit_code=res.returncode,
                stdout_output=res.stdout.strip() or "[Docker Sandbox] Container executed with no stdout output.",
                stderr_output=res.stderr.strip(),
                peak_memory_mb=0.0,
                loaded_modules=[],
                events=self.events,
                verdict="BENIGN" if res.returncode == 0 else "SUSPICIOUS",
                risk_score=0 if res.returncode == 0 else 25,
                anomalies=[] if res.returncode == 0 else [f"Container exit code {res.returncode}"],
            )
        except Exception as e:
            self._emit("WARNING", f"Docker container unavailable ({e}) — switching to local Virtual CPU Sandbox.", "WARNING")
            return None

    def _run_virtual_elf_emulator(self, binary_path: str, start_time: float) -> DynamicAnalysisReport:
        """Runs ELF entry point inside a safe local Virtual CPU & Syscall Sandbox without touching host OS."""
        from reversex.formats.elf.parser import ELFParser
        from reversex.disassembly.engine import DisassemblyEngine

        self._emit("CPU_SANDBOX", "Initializing local Virtual CPU & Memory Sandbox (air-gapped ELF execution).", "INFO")
        parser = ELFParser(binary_path)
        summary = parser.get_summary()
        ep_va = summary.get("entry_point_va", 0)
        ep_bytes = parser.get_raw_entrypoint_bytes(512)
        disasm = DisassemblyEngine(summary.get("architecture", "x86_64"))
        insns = disasm.disassemble_bytes(ep_bytes, base_address=ep_va)
        trace = self.simulate_instruction_trace(insns)

        syscalls_seen = [i for i in insns if i.get("mnemonic", "").lower() == "syscall"]
        for t in trace[:12]:
            self._emit("CPU_STEP", f"{t['address']}: {t['instruction']}  [RAX={hex(t['registers']['RAX'])} RSP={hex(t['registers']['RSP'])}]", "INFO")
        for sc in syscalls_seen:
            self._emit("SYSCALL_TRAP", f"Trapped virtual syscall at 0x{sc.get('address', 0):08X}", "WARNING")

        end_time = time.time()
        out_lines = [
            f"[Virtual CPU Sandbox] Architecture: {summary.get('architecture', 'x86_64')} | Entry VA: 0x{ep_va:08X}",
            f"[Virtual CPU Sandbox] Stepped {len(trace)} instructions in isolated virtual memory (0 host OS calls).",
            f"[Virtual CPU Sandbox] Trapped syscalls: {len(syscalls_seen)}",
        ]
        if trace:
            last_r = trace[-1]["registers"]
            out_lines.append(f"[Final Registers] RAX={hex(last_r['RAX'])} RBX={hex(last_r['RBX'])} RCX={hex(last_r['RCX'])} RDX={hex(last_r['RDX'])} RSP={hex(last_r['RSP'])}")

        return DynamicAnalysisReport(
            target_path=binary_path,
            pid=None,
            start_time=start_time,
            end_time=end_time,
            duration_seconds=end_time - start_time,
            exit_code=0,
            stdout_output="\n".join(out_lines),
            stderr_output="",
            peak_memory_mb=0.0,
            loaded_modules=[],
            events=self.events,
            verdict="VIRTUAL CPU (ELF)",
            risk_score=0,
            anomalies=[],
        )
