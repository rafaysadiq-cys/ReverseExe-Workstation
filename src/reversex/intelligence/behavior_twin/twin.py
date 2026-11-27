"""
ReverseX Digital Behavior Twin Engine
Synthesizes static structural artifacts, code blocks, imported APIs, and findings into a coherent semantic knowledge graph.
"""

from typing import Dict, Any, List
import networkx as nx


class DigitalBehaviorTwin:
    def __init__(self, sample_name: str):
        self.sample_name = sample_name
        self.graph = nx.DiGraph()
        self.findings: List[Dict[str, Any]] = []

    def build_from_pe(self, pe_summary: Dict[str, Any], sections: List[Dict[str, Any]], imports: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Synthesizes the Digital Behavior Twin from analyzed PE components.
        """
        # Root node: Sample Binary
        root_id = f"BIN:{self.sample_name}"
        self.graph.add_node(root_id, label=self.sample_name, type="BINARY", arch=pe_summary.get("architecture"))

        # Add Section Nodes
        for sec in sections:
            sec_id = f"SEC:{sec['name']}"
            self.graph.add_node(
                sec_id,
                label=f"Section {sec['name']}",
                type="SECTION",
                entropy=sec["entropy"],
                executable=sec["is_executable"],
                writable=sec["is_writable"],
            )
            self.graph.add_edge(root_id, sec_id, relation="CONTAINS_SECTION")

            # Check W+X permission hazard
            if sec.get("wx_violation"):
                find_id = f"FIND:WX_{sec['name']}"
                self.graph.add_node(
                    find_id,
                    label=f"W^X Permission Violation ({sec['name']})",
                    type="FINDING",
                    severity="Critical",
                    mitre="T1055",
                )
                self.graph.add_edge(sec_id, find_id, relation="HAS_VULNERABILITY")
                self.findings.append({
                    "title": f"W^X Violation in {sec['name']}",
                    "category": "Memory Structure",
                    "severity": "Critical",
                    "confidence": "Confirmed",
                    "description": f"Section {sec['name']} is simultaneously Writable and Executable.",
                    "mitre": "T1055",
                })

        # Add Import Nodes & Categorize
        imported_categories = {}
        for imp in imports:
            lib = imp["library"]
            func = imp["function"]
            cat = imp["category"]
            sev = imp["severity"]

            lib_id = f"LIB:{lib.lower()}"
            if not self.graph.has_node(lib_id):
                self.graph.add_node(lib_id, label=lib, type="LIBRARY")
                self.graph.add_edge(root_id, lib_id, relation="DEPENDS_ON")

            func_id = f"API:{lib.lower()}!{func}"
            self.graph.add_node(func_id, label=func, type="IMPORT_API", category=cat, severity=sev)
            self.graph.add_edge(lib_id, func_id, relation="EXPOSES_API")

            imported_categories.setdefault(cat, []).append(func)

        # Pattern Synthesis: Process Injection Chain
        injection_apis = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}
        present_injection = [f for f in imports if f["function"] in injection_apis]
        if len(present_injection) >= 2:
            find_id = "FIND:PROCESS_INJECTION_CHAIN"
            self.graph.add_node(
                find_id,
                label="Process Injection Capability Chain",
                type="FINDING",
                severity="Critical",
                mitre="T1055",
            )
            self.graph.add_edge(root_id, find_id, relation="POSSESSES_CAPABILITY")
            for imp in present_injection:
                func_id = f"API:{imp['library'].lower()}!{imp['function']}"
                if self.graph.has_node(func_id):
                    self.graph.add_edge(func_id, find_id, relation="CONTRIBUTES_TO")

            self.findings.append({
                "title": "Process Injection Capability Chain",
                "category": "Behavioral Pattern",
                "severity": "Critical",
                "confidence": "Strong",
                "description": "Binary imports APIs capable of cross-process allocation, writing, and thread execution.",
                "mitre": "T1055",
            })

        # Pattern Synthesis: Evasion / Anti-Debugging
        anti_debug_apis = {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"}
        present_evasion = [f for f in imports if f["function"] in anti_debug_apis]
        if present_evasion:
            find_id = "FIND:EVASION_ANTI_DEBUG"
            self.graph.add_node(
                find_id,
                label="Anti-Analysis & Evasion Capabilities",
                type="FINDING",
                severity="Medium",
                mitre="T1622",
            )
            self.graph.add_edge(root_id, find_id, relation="POSSESSES_CAPABILITY")
            for imp in present_evasion:
                func_id = f"API:{imp['library'].lower()}!{imp['function']}"
                if self.graph.has_node(func_id):
                    self.graph.add_edge(func_id, find_id, relation="CONTRIBUTES_TO")

            self.findings.append({
                "title": "Anti-Debugging Detection Routines",
                "category": "Defense Evasion",
                "severity": "Medium",
                "confidence": "Confirmed",
                "description": "Binary declares direct debugger-detection functions.",
                "mitre": "T1622",
            })

        # Pattern Synthesis: Network & Socket Communication (Windows & Linux Syscalls)
        net_apis = {
            "sys_connect", "sys_accept", "sys_sendto", "sys_recvfrom", "sys_socket",
            "connect", "accept", "send", "recv", "WSAStartup", "InternetOpenA", "InternetOpenW",
        }
        present_net = [f for f in imports if f.get("function") in net_apis]
        if present_net:
            find_id = "FIND:NETWORK_COMMS"
            names = ", ".join(sorted({f["function"] for f in present_net})[:6])
            self.graph.add_node(find_id, label="Network Socket Communication", type="FINDING", severity="Medium", mitre="T1071")
            self.graph.add_edge(root_id, find_id, relation="POSSESSES_CAPABILITY")
            self.findings.append({
                "title": "Network Socket & Data Transfer",
                "category": "Command & Control",
                "severity": "Medium",
                "confidence": "Confirmed",
                "description": f"Binary invokes network socket routines ({names}).",
                "mitre": "T1071",
            })

        # Pattern Synthesis: Process / Thread Spawning & Signal Control
        proc_apis = {"sys_clone", "sys_fork", "sys_vfork", "sys_execve", "sys_kill", "CreateProcessA", "CreateProcessW", "ShellExecuteA"}
        present_proc = [f for f in imports if f.get("function") in proc_apis]
        if present_proc:
            find_id = "FIND:PROCESS_CONTROL"
            names = ", ".join(sorted({f["function"] for f in present_proc})[:6])
            sev = "High" if any(f["function"] in ("sys_execve", "CreateProcessA", "CreateProcessW") for f in present_proc) else "Medium"
            self.graph.add_node(find_id, label="Process & Signal Control", type="FINDING", severity=sev, mitre="T1106")
            self.graph.add_edge(root_id, find_id, relation="POSSESSES_CAPABILITY")
            self.findings.append({
                "title": "Process Spawning & Signal Control",
                "category": "Execution",
                "severity": sev,
                "confidence": "Confirmed",
                "description": f"Binary contains process/thread or signal routines ({names}).",
                "mitre": "T1106",
            })

        # Pattern Synthesis: File System & Permission Modification
        fs_apis = {"sys_chmod", "sys_fchmod", "sys_unlink", "sys_openat", "chmod", "unlink", "DeleteFileA", "DeleteFileW"}
        present_fs = [f for f in imports if f.get("function") in fs_apis]
        if present_fs:
            find_id = "FIND:FS_MODIFICATION"
            names = ", ".join(sorted({f["function"] for f in present_fs})[:6])
            self.graph.add_node(find_id, label="File & Permission Modification", type="FINDING", severity="Low", mitre="T1222.002")
            self.graph.add_edge(root_id, find_id, relation="POSSESSES_CAPABILITY")
            self.findings.append({
                "title": "File System & Permission Modification",
                "category": "Defense Evasion",
                "severity": "Low",
                "confidence": "Confirmed",
                "description": f"Binary modifies file permissions or deletes/opens files ({names}).",
                "mitre": "T1222.002",
            })

        # Pattern Synthesis: High-Entropy / Packed Sections
        packed_secs = [s["name"] for s in sections if s.get("entropy", 0.0) >= 7.2]
        if packed_secs:
            self.findings.append({
                "title": f"High-Entropy Section ({', '.join(packed_secs[:3])})",
                "category": "Obfuscation / Packing",
                "severity": "Medium",
                "confidence": "Strong",
                "description": "Section entropy >= 7.2 indicates compressed, encrypted, or packed data.",
                "mitre": "T1027",
            })

        return self.export_model()

    def export_model(self) -> Dict[str, Any]:
        """Serializes the Digital Behavior Twin into structured node/edge lists."""
        nodes = []
        for n, data in self.graph.nodes(data=True):
            nodes.append({"id": n, **data})

        edges = []
        for u, v, data in self.graph.edges(data=True):
            edges.append({"source": u, "target": v, **data})

        return {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "nodes": nodes,
            "edges": edges,
            "findings": self.findings,
        }
