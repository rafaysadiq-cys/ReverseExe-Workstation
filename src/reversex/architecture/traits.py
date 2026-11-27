"""
ReverseX Rust-Idiomatic Trait Definitions
Defines core system traits and interface contracts mirroring the reversex-core Rust crate.
"""

from typing import Protocol, Dict, Any, List, Optional
from reversex.architecture.result import Result


class BinaryParserTrait(Protocol):
    """Trait implemented by all executable format parsers (PE, ELF, Mach-O)."""

    def get_summary(self) -> Dict[str, Any]:
        ...

    def get_sections(self) -> List[Dict[str, Any]]:
        ...

    def get_imports(self) -> List[Dict[str, Any]]:
        ...

    def get_exports(self) -> List[Dict[str, Any]]:
        ...

    def get_executable_section_data(self) -> Optional[Dict[str, Any]]:
        ...

    def get_raw_entrypoint_bytes(self, length: int = 128) -> bytes:
        ...


class DisassemblerTrait(Protocol):
    """Trait for multi-architecture machine code instruction decoding."""

    def disassemble_bytes(self, code_bytes: bytes, base_address: int = 0) -> List[Dict[str, Any]]:
        ...

    def partition_basic_blocks(self, instructions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        ...


class AIAssistantTrait(Protocol):
    """Trait for automated assembly explanation and CWE vulnerability auditing."""

    def analyze_function(
        self,
        func_name: str,
        instructions: List[Dict[str, Any]],
        decompiled_c: str = "",
        imported_apis: Optional[Dict[int, str]] = None,
    ) -> Any:
        ...


class DynamicSandboxTrait(Protocol):
    """Trait for sandboxed execution and runtime telemetry gathering."""

    def execute_and_monitor(
        self,
        binary_path: str,
        args: Optional[List[str]] = None,
        timeout_seconds: int = 10,
    ) -> Any:
        ...
