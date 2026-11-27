"""
ReverseX Deep PE (Portable Executable) Parser
Extracts DOS/NT headers, sections, imports, exports, certificates, and anomalies.
"""

import os
from typing import Dict, Any, List, Optional
import pefile
from reversex.core.file_intelligence.entropy import calculate_entropy


# API Threat Classification mapping
API_CLASSIFICATIONS = {
    # Process Injection
    "VirtualAllocEx": ("Process Injection", "High", "T1055"),
    "WriteProcessMemory": ("Process Injection", "High", "T1055"),
    "CreateRemoteThread": ("Process Injection", "Critical", "T1055"),
    "QueueUserAPC": ("Process Injection (EarlyBird)", "High", "T1055"),
    "SetThreadContext": ("Thread Hijacking", "High", "T1055.003"),
    "NtUnmapViewOfSection": ("Process Hollowing", "Critical", "T1055.012"),
    "ZwUnmapViewOfSection": ("Process Hollowing", "Critical", "T1055.012"),
    
    # Process Spawning
    "CreateProcessA": ("Process Spawning", "Low", "T1059"),
    "CreateProcessW": ("Process Spawning", "Low", "T1059"),
    "ShellExecuteA": ("Command Execution", "Low", "T1059"),
    "ShellExecuteW": ("Command Execution", "Low", "T1059"),
    "WinExec": ("Legacy Execution", "Medium", "T1059"),
    
    # Evasion & Anti-Debugging
    "IsDebuggerPresent": ("Anti-Debugging", "Medium", "T1622"),
    "CheckRemoteDebuggerPresent": ("Anti-Debugging", "Medium", "T1622"),
    "NtQueryInformationProcess": ("Anti-Debugging / Evasion", "Medium", "T1622"),
    "OutputDebugStringA": ("Anti-Debugging", "Low", "T1622"),
    
    # Persistence
    "RegSetValueExA": ("Registry Persistence", "Medium", "T1547.001"),
    "RegSetValueExW": ("Registry Persistence", "Medium", "T1547.001"),
    "RegCreateKeyExA": ("Registry Modification", "Low", "T1112"),
    "RegCreateKeyExW": ("Registry Modification", "Low", "T1112"),
    
    # Networking
    "WSAStartup": ("Networking Socket Init", "Informational", "T1071"),
    "connect": ("Network Socket Connect", "Medium", "T1071"),
    "InternetOpenA": ("HTTP Client Init", "Low", "T1071.001"),
    "InternetOpenW": ("HTTP Client Init", "Low", "T1071.001"),
    "InternetOpenUrlA": ("HTTP Outbound Request", "Medium", "T1071.001"),
    "InternetOpenUrlW": ("HTTP Outbound Request", "Medium", "T1071.001"),
    "URLDownloadToFileA": ("File Download Artifact", "High", "T1105"),
    "URLDownloadToFileW": ("File Download Artifact", "High", "T1105"),
    
    # Cryptography
    "CryptEncrypt": ("Data Encryption", "Medium", "T1486"),
    "CryptDecrypt": ("Data Decryption", "Medium", "T1140"),
    "CryptAcquireContextA": ("Crypto Provider Init", "Low", "T1486"),
}


class PEParser:
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.pe: Optional[pefile.PE] = None
        self._load()

    def _load(self) -> None:
        try:
            self.pe = pefile.PE(self.file_path, fast_load=False)
        except Exception as e:
            raise ValueError(f"Failed to parse PE binary: {str(e)}")

    def get_summary(self) -> Dict[str, Any]:
        """Extracts high-level machine, header, and architecture summary."""
        is_64bit = self.pe.FILE_HEADER.Machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]
        arch_str = "x86_64 (64-bit)" if is_64bit else "x86 (32-bit)"

        entry_point = self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        image_base = self.pe.OPTIONAL_HEADER.ImageBase
        num_sections = self.pe.FILE_HEADER.NumberOfSections
        timestamp = self.pe.FILE_HEADER.TimeDateStamp

        # Characteristics
        characteristics = []
        if self.pe.is_dll():
            characteristics.append("DLL")
        if self.pe.is_exe():
            characteristics.append("Executable")
        if self.pe.is_driver():
            characteristics.append("System Driver")

        # Mitigations
        dll_chars = self.pe.OPTIONAL_HEADER.DllCharacteristics
        mitigations = {
            "ASLR": bool(dll_chars & pefile.DLL_CHARACTERISTICS["IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE"]),
            "DEP_NX": bool(dll_chars & pefile.DLL_CHARACTERISTICS["IMAGE_DLLCHARACTERISTICS_NX_COMPAT"]),
            "CFG": bool(dll_chars & pefile.DLL_CHARACTERISTICS["IMAGE_DLLCHARACTERISTICS_GUARD_CF"]),
            "HighEntropyVA": bool(dll_chars & pefile.DLL_CHARACTERISTICS["IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA"]),
            "SEH": not bool(dll_chars & pefile.DLL_CHARACTERISTICS["IMAGE_DLLCHARACTERISTICS_NO_SEH"]),
        }

        # Overlay check
        overlay_offset = self.pe.get_overlay_data_start_offset()
        has_overlay = overlay_offset is not None
        overlay_size = len(self.pe.get_overlay()) if has_overlay and self.pe.get_overlay() else 0

        # Imphash
        imphash = self.pe.get_imphash()

        # Authenticode Security Directory check (IMAGE_DIRECTORY_ENTRY_SECURITY = 4)
        is_signed = False
        signature_size = 0
        try:
            sec_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
            if sec_idx < len(self.pe.OPTIONAL_HEADER.DATA_DIRECTORY):
                sec_dir = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx]
                if sec_dir.VirtualAddress > 0 and sec_dir.Size > 0:
                    is_signed = True
                    signature_size = sec_dir.Size
        except Exception:
            pass

        return {
            "architecture": arch_str,
            "is_64bit": is_64bit,
            "entry_point_rva": entry_point,
            "entry_point_va": image_base + entry_point,
            "image_base": image_base,
            "number_of_sections": num_sections,
            "timestamp": timestamp,
            "characteristics": characteristics,
            "mitigations": mitigations,
            "imphash": imphash,
            "has_overlay": has_overlay,
            "overlay_size": overlay_size,
            "is_signed": is_signed,
            "signature_size": signature_size,
        }

    def get_sections(self) -> List[Dict[str, Any]]:
        """Parses and audits all PE sections with entropy and W^X checks."""
        sections = []
        for sec in self.pe.sections:
            name = sec.Name.decode("utf-8", errors="ignore").strip("\x00")
            raw_data = sec.get_data()
            sec_entropy = calculate_entropy(raw_data)
            
            is_exec = bool(sec.Characteristics & pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_EXECUTE"])
            is_write = bool(sec.Characteristics & pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_WRITE"])
            is_read = bool(sec.Characteristics & pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_READ"])

            # Anomaly: W+X permissions violation
            wx_violation = is_exec and is_write
            is_suspicious_entropy = sec_entropy > 7.2

            sections.append({
                "name": name,
                "virtual_address": sec.VirtualAddress,
                "virtual_size": sec.Misc_VirtualSize,
                "raw_size": sec.SizeOfRawData,
                "raw_offset": sec.PointerToRawData,
                "entropy": sec_entropy,
                "is_executable": is_exec,
                "is_writable": is_write,
                "is_readable": is_read,
                "wx_violation": wx_violation,
                "is_packed_suspicion": is_suspicious_entropy,
            })
        return sections

    def get_imports(self) -> List[Dict[str, Any]]:
        """Parses imported DLLs and function names, annotating with threat taxonomy."""
        imports = []
        if not hasattr(self.pe, "DIRECTORY_ENTRY_IMPORT"):
            return imports

        for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("utf-8", errors="ignore")
            for imp in entry.imports:
                func_name = imp.name.decode("utf-8", errors="ignore") if imp.name else f"Ordinal_{imp.ordinal}"
                rva = imp.address
                
                # Behavioral category lookup
                classification = API_CLASSIFICATIONS.get(func_name, ("Standard API", "Informational", None))
                category, severity, mitre = classification

                imports.append({
                    "library": dll_name,
                    "function": func_name,
                    "rva": rva,
                    "ordinal": imp.ordinal,
                    "category": category,
                    "severity": severity,
                    "mitre": mitre,
                })
        return imports

    def get_exports(self) -> List[Dict[str, Any]]:
        """Parses exported functions, ordinals, and RVAs."""
        exports = []
        if not hasattr(self.pe, "DIRECTORY_ENTRY_EXPORT"):
            return exports

        for exp in self.pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = exp.name.decode("utf-8", errors="ignore") if exp.name else f"Ordinal_{exp.ordinal}"
            exports.append({
                "name": name,
                "ordinal": exp.ordinal,
                "rva": exp.address,
            })
        return exports

    def get_executable_section_data(self) -> Optional[Dict[str, Any]]:
        """Returns raw bytes and base virtual address of the primary executable code section."""
        if not self.pe:
            return None
        image_base = self.pe.OPTIONAL_HEADER.ImageBase
        for sec in self.pe.sections:
            if sec.Characteristics & pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_EXECUTE"]:
                return {
                    "name": sec.Name.decode("utf-8", errors="ignore").strip("\x00"),
                    "va": image_base + sec.VirtualAddress,
                    "rva": sec.VirtualAddress,
                    "data": sec.get_data(),
                }
        return None

    def get_raw_entrypoint_bytes(self, length: int = 128) -> bytes:
        """Retrieves raw machine code bytes at the entry point."""
        try:
            ep = self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
            return self.pe.get_data(ep, length)
        except Exception:
            return b""
