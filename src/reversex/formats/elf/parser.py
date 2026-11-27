"""
ReverseX Deep ELF (Executable and Linkable Format) Parser
Extracts ELF32/ELF64 headers, program segments, section headers, dynamic symbols,
and security mitigations (NX, PIE, Stack Canary, RELRO).
"""

import os
import struct
from typing import Dict, Any, List, Optional
from reversex.core.file_intelligence.entropy import calculate_entropy


ELF_MAGIC = b"\x7fELF"

ELF_MACHINES = {
    3: "i386 (x86 32-bit)",
    62: "x86_64 (AMD64 64-bit)",
    40: "ARM (32-bit)",
    183: "AArch64 (ARM 64-bit)",
    243: "RISC-V",
    8: "MIPS",
}

ELF_TYPES = {
    1: "Relocatable Object (.o)",
    2: "Executable (Static / Non-PIE)",
    3: "Shared Object / PIE Executable (.so)",
    4: "Core Dump",
}

SEGMENT_TYPES = {
    0: "PT_NULL",
    1: "PT_LOAD",
    2: "PT_DYNAMIC",
    3: "PT_INTERP",
    4: "PT_NOTE",
    5: "PT_SHLIB",
    6: "PT_PHDR",
    7: "PT_TLS",
    0x6474e550: "PT_GNU_EH_FRAME",
    0x6474e551: "PT_GNU_STACK",
    0x6474e552: "PT_GNU_RELRO",
}

# Linux API Threat Classification taxonomy
LINUX_API_CLASSIFICATIONS = {
    # Process Execution & Spawning
    "system": ("Command Execution", "High", "T1059.004"),
    "execve": ("Direct Process Execution", "Medium", "T1059.004"),
    "execvp": ("Process Execution", "Medium", "T1059.004"),
    "execl": ("Process Execution", "Medium", "T1059.004"),
    "fork": ("Process Forking", "Low", "T1059"),
    "vfork": ("Process Forking", "Low", "T1059"),
    "popen": ("Command Pipe Execution", "High", "T1059.004"),

    # Anti-Debugging & Evasion
    "ptrace": ("Anti-Debugging / Process Tracing", "High", "T1622"),
    "prctl": ("Process Control / Evasion", "Medium", "T1622"),

    # Memory Manipulation / Injection
    "mprotect": ("Memory Permission Change (W+X)", "High", "T1055"),
    "mmap": ("Memory Allocation", "Low", "T1055"),
    "process_vm_writev": ("Process Memory Write / Injection", "Critical", "T1055"),
    "process_vm_readv": ("Process Memory Read / Scraping", "High", "T1055"),

    # Dynamic Linking / Shared Libraries
    "dlopen": ("Dynamic Shared Object Loading", "Medium", "T1129"),
    "dlsym": ("Dynamic Symbol Resolution", "Medium", "T1129"),

    # Networking
    "socket": ("Network Socket Creation", "Informational", "T1071"),
    "connect": ("Network Socket Connect", "Medium", "T1071"),
    "bind": ("Network Port Binding", "Informational", "T1071"),
    "send": ("Network Data Transmission", "Low", "T1071"),
    "recv": ("Network Data Ingestion", "Low", "T1071"),

    # Defense Evasion / Rootkits
    "unlink": ("File Self-Deletion", "Low", "T1070.004"),
    "remove": ("File Removal", "Low", "T1070.004"),
    "chmod": ("Permission Modification", "Low", "T1222.002"),
}


# Linux x86_64 Syscall Table (real kernel syscall numbers)
LINUX_X64_SYSCALLS = {
    0: "sys_read",
    1: "sys_write",
    2: "sys_open",
    3: "sys_close",
    4: "sys_stat",
    5: "sys_fstat",
    9: "sys_mmap",
    10: "sys_mprotect",
    11: "sys_munmap",
    12: "sys_brk",
    21: "sys_access",
    32: "sys_dup",
    33: "sys_dup2",
    39: "sys_getpid",
    41: "sys_socket",
    42: "sys_connect",
    43: "sys_accept",
    44: "sys_sendto",
    45: "sys_recvfrom",
    49: "sys_bind",
    50: "sys_listen",
    56: "sys_clone",
    57: "sys_fork",
    58: "sys_vfork",
    59: "sys_execve",
    60: "sys_exit",
    61: "sys_wait4",
    62: "sys_kill",
    63: "sys_uname",
    79: "sys_getcwd",
    80: "sys_chdir",
    87: "sys_unlink",
    90: "sys_chmod",
    101: "sys_ptrace",
    102: "sys_getuid",
    157: "sys_prctl",
    158: "sys_arch_prctl",
    202: "sys_futex",
    231: "sys_exit_group",
    257: "sys_openat",
    262: "sys_newfstatat",
    318: "sys_getrandom",
}


class ELFParser:
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.raw_data = b""
        self.is_64bit = True
        self.endianness = "<"  # '<' for little-endian, '>' for big-endian
        self.header: Dict[str, Any] = {}
        self.segments: List[Dict[str, Any]] = []
        self.sections: List[Dict[str, Any]] = []
        self.symbols: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if not os.path.exists(self.file_path):
            raise FileNotFoundError(f"Binary not found: {self.file_path}")

        with open(self.file_path, "rb") as f:
            self.raw_data = f.read()

        if len(self.raw_data) < 52 or not self.raw_data.startswith(ELF_MAGIC):
            raise ValueError(f"File is not a valid ELF binary: {self.file_path}")

        # Parse ELF Identification
        ei_class = self.raw_data[4]
        self.is_64bit = (ei_class == 2)
        ei_data = self.raw_data[5]
        self.endianness = "<" if ei_data == 1 else ">"

        self._parse_header()
        self._parse_segments()
        self._parse_sections()
        self._parse_symbols()

    def _parse_header(self) -> None:
        prefix = self.endianness
        if self.is_64bit:
            fmt = prefix + "16sHHIQQQIHHHHHH"
            fields = struct.unpack_from(fmt, self.raw_data, 0)
            self.header = {
                "e_type": fields[1],
                "e_machine": fields[2],
                "e_version": fields[3],
                "e_entry": fields[4],
                "e_phoff": fields[5],
                "e_shoff": fields[6],
                "e_flags": fields[7],
                "e_ehsize": fields[8],
                "e_phentsize": fields[9],
                "e_phnum": fields[10],
                "e_shentsize": fields[11],
                "e_shnum": fields[12],
                "e_shstrndx": fields[13],
            }
        else:
            fmt = prefix + "16sHHIIIIIHHHHHH"
            fields = struct.unpack_from(fmt, self.raw_data, 0)
            self.header = {
                "e_type": fields[1],
                "e_machine": fields[2],
                "e_version": fields[3],
                "e_entry": fields[4],
                "e_phoff": fields[5],
                "e_shoff": fields[6],
                "e_flags": fields[7],
                "e_ehsize": fields[8],
                "e_phentsize": fields[9],
                "e_phnum": fields[10],
                "e_shentsize": fields[11],
                "e_shnum": fields[12],
                "e_shstrndx": fields[13],
            }

    def _parse_segments(self) -> None:
        phoff = self.header["e_phoff"]
        phentsize = self.header["e_phentsize"]
        phnum = self.header["e_phnum"]

        self.segments = []
        prefix = self.endianness

        for i in range(phnum):
            offset = phoff + i * phentsize
            if offset + phentsize > len(self.raw_data):
                break

            if self.is_64bit:
                # 64-bit Program Header: type(4), flags(4), offset(8), vaddr(8), paddr(8), filesz(8), memsz(8), align(8)
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                    prefix + "IIQQQQQQ", self.raw_data, offset
                )
            else:
                # 32-bit Program Header: type(4), offset(4), vaddr(4), paddr(4), filesz(4), memsz(4), flags(4), align(4)
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
                    prefix + "IIIIIIII", self.raw_data, offset
                )

            type_name = SEGMENT_TYPES.get(p_type, f"0x{p_type:X}")
            self.segments.append({
                "type": type_name,
                "raw_type": p_type,
                "flags": p_flags,
                "offset": p_offset,
                "virtual_address": p_vaddr,
                "file_size": p_filesz,
                "mem_size": p_memsz,
                "is_executable": bool(p_flags & 1),
                "is_writable": bool(p_flags & 2),
                "is_readable": bool(p_flags & 4),
            })

    def _parse_sections(self) -> None:
        shoff = self.header["e_shoff"]
        shentsize = self.header["e_shentsize"]
        shnum = self.header["e_shnum"]
        shstrndx = self.header["e_shstrndx"]

        self.sections = []
        if shoff == 0 or shnum == 0:
            return

        prefix = self.endianness
        raw_sections = []

        for i in range(shnum):
            offset = shoff + i * shentsize
            if offset + shentsize > len(self.raw_data):
                break

            if self.is_64bit:
                # 64-bit Section Header: name(4), type(4), flags(8), addr(8), offset(8), size(8), link(4), info(4), addralign(8), entsize(8)
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
                    prefix + "IIQQQQIIQQ", self.raw_data, offset
                )
            else:
                # 32-bit Section Header: name(4), type(4), flags(4), addr(4), offset(4), size(4), link(4), info(4), addralign(4), entsize(4)
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
                    prefix + "IIIIIIIIII", self.raw_data, offset
                )

            raw_sections.append({
                "name_idx": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            })

        # Extract String Table for section names
        shstr_data = b""
        if shstrndx < len(raw_sections):
            shstr_hdr = raw_sections[shstrndx]
            str_start = shstr_hdr["offset"]
            str_end = str_start + shstr_hdr["size"]
            shstr_data = self.raw_data[str_start:str_end]

        for s in raw_sections:
            name_idx = s["name_idx"]
            name = ""
            if name_idx < len(shstr_data):
                null_pos = shstr_data.find(b"\x00", name_idx)
                if null_pos != -1:
                    name = shstr_data[name_idx:null_pos].decode("utf-8", errors="ignore")
                else:
                    name = shstr_data[name_idx:].decode("utf-8", errors="ignore")

            s_data = self.raw_data[s["offset"]:s["offset"] + s["size"]]
            sec_entropy = calculate_entropy(s_data) if s["size"] > 0 else 0.0

            is_exec = bool(s["flags"] & 4)      # SHF_EXECINSTR
            is_write = bool(s["flags"] & 1)     # SHF_WRITE
            is_read = bool(s["flags"] & 2)      # SHF_ALLOC

            self.sections.append({
                "name": name if name else f"Section_{len(self.sections)}",
                "virtual_address": s["addr"],
                "virtual_size": s["size"],
                "raw_size": s["size"],
                "raw_offset": s["offset"],
                "entropy": sec_entropy,
                "is_executable": is_exec,
                "is_writable": is_write,
                "is_readable": is_read,
                "wx_violation": (is_exec and is_write),
                "is_packed_suspicion": (sec_entropy > 7.2),
                "type": s["type"],
                "link": s["link"],
                "entsize": s["entsize"],
                "data": s_data,
            })

    def _parse_symbols(self) -> None:
        """Parses imported dynamic symbols (.dynsym) and static symbols (.symtab)."""
        self.symbols = []
        prefix = self.endianness

        # Find .dynsym or .symtab section
        sym_sec = None
        str_sec = None

        for s in self.sections:
            if s["name"] == ".dynsym" or (s["type"] == 11):  # SHT_DYNSYM
                sym_sec = s
                # Link points to associated string table
                if s["link"] < len(self.sections):
                    str_sec = self.sections[s["link"]]
                break

        if not sym_sec:
            for s in self.sections:
                if s["name"] == ".symtab" or (s["type"] == 2):  # SHT_SYMTAB
                    sym_sec = s
                    if s["link"] < len(self.sections):
                        str_sec = self.sections[s["link"]]
                    break

        if not sym_sec or not str_sec:
            return

        str_data = str_sec.get("data", b"")
        sym_data = sym_sec.get("data", b"")
        entsize = sym_sec["entsize"] if sym_sec["entsize"] > 0 else (24 if self.is_64bit else 16)
        num_syms = len(sym_data) // entsize

        for i in range(num_syms):
            offset = i * entsize
            if offset + entsize > len(sym_data):
                break

            if self.is_64bit:
                # 64-bit Symbol: st_name(4), st_info(1), st_other(1), st_shndx(2), st_value(8), st_size(8)
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                    prefix + "IBBHQQ", sym_data, offset
                )
            else:
                # 32-bit Symbol: st_name(4), st_value(4), st_size(4), st_info(1), st_other(1), st_shndx(2)
                st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(
                    prefix + "IIIBBH", sym_data, offset
                )

            # Resolve name in string table
            sym_name = ""
            if st_name < len(str_data):
                null_pos = str_data.find(b"\x00", st_name)
                if null_pos != -1:
                    sym_name = str_data[st_name:null_pos].decode("utf-8", errors="ignore")
                else:
                    sym_name = str_data[st_name:].decode("utf-8", errors="ignore")

            if sym_name:
                is_imported = (st_shndx == 0)  # SHN_UNDEF means imported from external shared library
                classification = LINUX_API_CLASSIFICATIONS.get(sym_name, ("Standard API", "Informational", None))
                category, severity, mitre = classification

                self.symbols.append({
                    "name": sym_name,
                    "address": st_value,
                    "size": st_size,
                    "is_imported": is_imported,
                    "shndx": st_shndx,
                    "category": category,
                    "severity": severity,
                    "mitre": mitre,
                })

    def get_summary(self) -> Dict[str, Any]:
        """Provides high-level machine, header, and architecture summary for ELF."""
        machine_id = self.header.get("e_machine", 0)
        arch_str = ELF_MACHINES.get(machine_id, f"Machine_{machine_id}")
        type_id = self.header.get("e_type", 0)
        type_str = ELF_TYPES.get(type_id, f"Type_{type_id}")

        entry_point = self.header.get("e_entry", 0)
        num_sections = len(self.sections)

        # Mitigations check
        has_nx = True
        has_canary = any("__stack_chk_fail" in s["name"] for s in self.symbols)
        has_pie = (type_id == 3)  # ET_DYN indicates Position Independent Executable / Shared Object
        has_relro = any(seg["raw_type"] == 0x6474e552 for seg in self.segments)

        for seg in self.segments:
            if seg["raw_type"] == 0x6474e551:  # PT_GNU_STACK
                if seg["is_executable"]:
                    has_nx = False  # Stack is executable

        mitigations = {
            "ASLR": has_pie,
            "DEP_NX": has_nx,
            "CFG": False,  # Not applicable to ELF standard
            "Canary": has_canary,
            "RELRO": has_relro,
        }

        return {
            "format": "ELF32" if not self.is_64bit else "ELF64",
            "architecture": arch_str,
            "is_64bit": self.is_64bit,
            "entry_point_rva": entry_point,
            "entry_point_va": entry_point,
            "image_base": 0x400000 if not has_pie else 0x0,
            "number_of_sections": num_sections,
            "characteristics": [type_str, "Linux ELF Executable"],
            "mitigations": mitigations,
            "imphash": "N/A (ELF Dynsym)",
            "has_overlay": False,
            "overlay_size": 0,
        }

    def get_sections(self) -> List[Dict[str, Any]]:
        """Returns sections list formatted for the UI Sections table."""
        return self.sections

    def get_imports(self) -> List[Dict[str, Any]]:
        """
        Returns imported dynamic symbols (.dynsym), or if statically linked,
        extracts static POSIX/libc symbols (.symtab) and real Linux kernel syscalls from .text.
        """
        imported_list = []
        for sym in self.symbols:
            if sym.get("is_imported", False):
                imported_list.append({
                    "library": "libc.so / dynamic",
                    "function": sym["name"],
                    "rva": sym["address"],
                    "ordinal": 0,
                    "category": sym["category"],
                    "severity": sym["severity"],
                    "mitre": sym["mitre"],
                })

        if imported_list:
            return imported_list

        # Fallback 1: Static ELF with .symtab — extract known OS / libc routines
        for sym in self.symbols:
            name = sym.get("name", "")
            base_name = name.lstrip("_")
            if name in LINUX_API_CLASSIFICATIONS or base_name in LINUX_API_CLASSIFICATIONS:
                cat, sev, mitre = LINUX_API_CLASSIFICATIONS.get(
                    name, LINUX_API_CLASSIFICATIONS.get(base_name, ("System Routine", "Informational", None))
                )
                imported_list.append({
                    "library": "libc (static)",
                    "function": name,
                    "rva": sym.get("address", 0),
                    "ordinal": 0,
                    "category": cat,
                    "severity": sev,
                    "mitre": mitre,
                })

        if imported_list:
            return imported_list

        # Fallback 2: Stripped Static ELF — decode real Linux syscall sites in .text
        code_sec = self.get_executable_section_data()
        if code_sec and self.is_64bit and code_sec.get("data"):
            data = code_sec["data"]
            base_va = code_sec.get("va", 0)
            seen_syscalls = set()
            pos = 0
            while True:
                idx = data.find(b"\x0f\x05", pos)  # x86_64 'syscall' opcode
                if idx == -1:
                    break
                pos = idx + 2

                # Look back up to 24 bytes for mov eax, imm32 (0xB8 <imm32>) or xor eax, eax (0x31 0xC0)
                sys_num = None
                window_start = max(0, idx - 24)
                window = data[window_start:idx]
                mov_idx = window.rfind(b"\xb8")
                if mov_idx != -1 and mov_idx + 5 <= len(window):
                    cand = struct.unpack_from("<I", window, mov_idx + 1)[0]
                    if cand <= 450:
                        sys_num = cand
                elif b"\x31\xc0" in window[-10:]:
                    sys_num = 0

                if sys_num is not None and sys_num in LINUX_X64_SYSCALLS:
                    sys_name = LINUX_X64_SYSCALLS[sys_num]
                    short_name = sys_name.replace("sys_", "")
                    if sys_name not in seen_syscalls:
                        seen_syscalls.add(sys_name)
                        cat, sev, mitre = LINUX_API_CLASSIFICATIONS.get(
                            short_name, ("Linux Kernel Syscall", "Informational", "T1106")
                        )
                        imported_list.append({
                            "library": f"kernel (syscall #{sys_num})",
                            "function": sys_name,
                            "rva": base_va + idx,
                            "ordinal": sys_num,
                            "category": cat,
                            "severity": sev,
                            "mitre": mitre,
                        })
                if len(imported_list) >= 80:
                    break

        return imported_list

    def get_exports(self) -> List[Dict[str, Any]]:
        """Returns exported / internal functions."""
        exported_list = []
        for sym in self.symbols:
            if not sym.get("is_imported", False):
                exported_list.append({
                    "name": sym["name"],
                    "ordinal": 0,
                    "rva": sym["address"],
                })
        return exported_list

    def get_executable_section_data(self) -> Optional[Dict[str, Any]]:
        """Returns raw bytes and base virtual address of the .text section (or largest executable section)."""
        for sec in self.sections:
            if sec.get("name") == ".text" and sec.get("data"):
                return {
                    "name": sec.get("name", ".text"),
                    "va": sec.get("virtual_address", 0),
                    "rva": sec.get("virtual_address", 0),
                    "data": sec.get("data", b""),
                }
        exec_secs = [s for s in self.sections if s.get("is_executable") and s.get("data")]
        if exec_secs:
            best = max(exec_secs, key=lambda s: len(s.get("data", b"")))
            return {
                "name": best.get("name", ".text"),
                "va": best.get("virtual_address", 0),
                "rva": best.get("virtual_address", 0),
                "data": best.get("data", b""),
            }
        return None

    def get_raw_entrypoint_bytes(self, length: int = 128) -> bytes:
        """Retrieves raw machine code bytes at the entry point."""
        entry = self.header.get("e_entry", 0)
        # Find which section or segment contains the entry point
        for sec in self.sections:
            va = sec.get("virtual_address", 0)
            sz = sec.get("raw_size", 0)
            if va <= entry < va + sz:
                offset_in_sec = entry - va
                return sec.get("data", b"")[offset_in_sec:offset_in_sec + length]

        for seg in self.segments:
            va = seg.get("virtual_address", 0)
            sz = seg.get("file_size", 0)
            if va <= entry < va + sz:
                file_off = seg.get("offset", 0) + (entry - va)
                return self.raw_data[file_off:file_off + length]

        return b""
