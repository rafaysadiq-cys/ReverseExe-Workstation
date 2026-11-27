//! ReverseX Core Traits Architecture
//! Defines strict, memory-safe Rust interfaces for binary parsing,
//! disassembly decoding, dynamic runtime analysis, and AI auditing.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BinaryFormat {
    Pe32,
    Pe32Plus,
    Elf32,
    Elf64,
    MachO,
    Raw,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Architecture {
    X86,
    X86_64,
    Arm,
    Aarch64,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionDescriptor {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub raw_size: u64,
    pub raw_offset: u64,
    pub entropy: f64,
    pub is_executable: bool,
    pub is_writable: bool,
    pub is_readable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportDescriptor {
    pub library: String,
    pub function: String,
    pub rva: u64,
    pub category: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinarySummary {
    pub format: BinaryFormat,
    pub architecture: Architecture,
    pub entry_point: u64,
    pub image_base: u64,
    pub number_of_sections: usize,
    pub is_64bit: bool,
}

/// Core trait required for all executable container parsers (PE, ELF, etc.)
pub trait BinaryParser {
    fn get_summary(&self) -> Result<BinarySummary, String>;
    fn get_sections(&self) -> Result<Vec<SectionDescriptor>, String>;
    fn get_imports(&self) -> Result<Vec<ImportDescriptor>, String>;
    fn get_code_bytes(&self) -> Result<Vec<u8>, String>;
}

/// Trait for machine instruction decoding
pub trait Disassembler {
    fn disassemble(&self, code: &[u8], base_address: u64) -> Result<Vec<InstructionDescriptor>, String>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstructionDescriptor {
    pub address: u64,
    pub mnemonic: String,
    pub op_str: String,
    pub bytes: Vec<u8>,
    pub is_branch: bool,
    pub is_call: bool,
    pub is_ret: bool,
}
