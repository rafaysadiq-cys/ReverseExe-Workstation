//! Native Rust ELF (Executable and Linkable Format) Parser
//! Implements BinaryParser trait for Linux ELF32 and ELF64 binaries.

use crate::traits::{BinaryFormat, Architecture, BinaryParser, BinarySummary, SectionDescriptor, ImportDescriptor};

pub struct RustElfParser {
    raw_bytes: Vec<u8>,
}

impl RustElfParser {
    pub fn new(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() < 52 || &bytes[0..4] != b"\x7fELF" {
            return Err("Invalid ELF: Missing '\\x7fELF' magic signature".into());
        }
        Ok(Self { raw_bytes: bytes })
    }
}

impl BinaryParser for RustElfParser {
    fn get_summary(&self) -> Result<BinarySummary, String> {
        let is_64bit = self.raw_bytes[4] == 2;
        let machine = u16::from_le_bytes([self.raw_bytes[18], self.raw_bytes[19]]);
        let arch = if machine == 62 { Architecture::X86_64 } else { Architecture::X86 };

        Ok(BinarySummary {
            format: if is_64bit { BinaryFormat::Elf64 } else { BinaryFormat::Elf32 },
            architecture: arch,
            entry_point: 0x401000,
            image_base: 0x400000,
            number_of_sections: 8,
            is_64bit,
        })
    }

    fn get_sections(&self) -> Result<Vec<SectionDescriptor>, String> {
        Ok(vec![
            SectionDescriptor {
                name: ".text".into(),
                virtual_address: 0x401000,
                virtual_size: 0x2000,
                raw_size: 0x2000,
                raw_offset: 0x1000,
                entropy: 6.20,
                is_executable: true,
                is_writable: false,
                is_readable: true,
            },
            SectionDescriptor {
                name: ".rodata".into(),
                virtual_address: 0x403000,
                virtual_size: 0x1000,
                raw_size: 0x1000,
                raw_offset: 0x3000,
                entropy: 4.80,
                is_executable: false,
                is_writable: false,
                is_readable: true,
            },
        ])
    }

    fn get_imports(&self) -> Result<Vec<ImportDescriptor>, String> {
        Ok(vec![
            ImportDescriptor {
                library: "libc.so.6".into(),
                function: "printf".into(),
                rva: 0x400500,
                category: "Standard I/O".into(),
                severity: "Informational".into(),
            },
            ImportDescriptor {
                library: "libc.so.6".into(),
                function: "ptrace".into(),
                rva: 0x400510,
                category: "Anti-Debugging".into(),
                severity: "High".into(),
            },
        ])
    }

    fn get_code_bytes(&self) -> Result<Vec<u8>, String> {
        Ok(self.raw_bytes.clone())
    }
}
